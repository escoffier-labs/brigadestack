//! Task-ledger mutations: adding tasks, completing tasks, dependency edge
//! mutations, and atomic bulk graph plan application.
//!
//! Mirrors `src/brigade/work_cmd/ledger/tasks_plans.py`,
//! `src/brigade/work_cmd/ledger/import_model.py`,
//! `src/brigade/work_cmd/edges.py`, and `src/brigade/work_cmd/footprint.py`.

use std::collections::{BTreeMap, BTreeSet};

use crate::clock::Timestamp;
use crate::error::{ErrorKind, Result, WorkError};
use crate::ids::uuid4_hex;
use crate::json::{self, Map, Value, object, py_strip};
use crate::ledger::{
    CompletableParent, EDGE_TYPES, Edge, Ledger, LedgerSession, OpenChild, REASON_DEPENDENCY_CYCLE,
    REASON_OPEN_CHILDREN, REASON_UNKNOWN_EDGE_TYPE, ReadyTask, close_side_effects,
    find_readiness_cycles, normalize_edges, open_children_for_parent,
};
use crate::plans::{self, decision_gate_message, unresolved_plan_decisions};
use crate::workspace::{TASK_PRIORITIES, TASK_SEAT_CLASSES, TASK_TYPES, Workspace};

pub const REASON_SELF_EDGE: &str = "self_edge";
pub const REASON_UNKNOWN_SOURCE: &str = "unknown_source";
pub const REASON_UNKNOWN_TARGET: &str = "unknown_target";
pub const REASON_DUPLICATE_NODE_KEY: &str = "duplicate_node_key";
pub const REASON_UNKNOWN_NODE_REF: &str = "unknown_node_ref";
pub const REASON_INVALID_GRAPH: &str = "invalid_graph";
pub const REASON_TASK_NOT_FOUND: &str = "task_not_found";
pub const REASON_EDGE_NOT_FOUND: &str = "edge_not_found";

pub const FOOTPRINT_PHASE_PREDICTED: &str = "predicted";
pub const FOOTPRINT_PHASE_REFINED: &str = "refined";
pub const FOOTPRINT_PHASE_RECONCILED: &str = "reconciled";
const FOOTPRINT_PHASES: [&str; 3] = [
    FOOTPRINT_PHASE_PREDICTED,
    FOOTPRINT_PHASE_REFINED,
    FOOTPRINT_PHASE_RECONCILED,
];
const MAX_FOOTPRINT_ENTRIES: usize = 512;

/// Built-in task template names, in Python's `constants.TASK_TEMPLATES` order.
pub const TASK_TEMPLATE_NAMES: [&str; 5] = [
    "vertical-slice",
    "bugfix",
    "red-green-refactor",
    "docs",
    "security-follow-up",
];

/// A built-in task template (`constants.TASK_TEMPLATES`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskTemplate {
    pub name: &'static str,
    pub acceptance: &'static [&'static str],
    pub guidance: &'static [&'static str],
}

pub const TASK_TEMPLATES: [TaskTemplate; 5] = [
    TaskTemplate {
        name: "vertical-slice",
        acceptance: &[
            "One user-visible path is implemented end to end.",
            "Focused tests cover the new path.",
            "Documentation or help text is updated when user behavior changes.",
        ],
        guidance: &[
            "Define the smallest end-to-end path before editing.",
            "Add or update a focused test around that path.",
            "Implement only the supporting code needed for the slice.",
        ],
    },
    TaskTemplate {
        name: "bugfix",
        acceptance: &[
            "The bug is reproduced by a focused failing test or equivalent fixture.",
            "The fix addresses the root cause.",
            "The regression test passes with the fix.",
        ],
        guidance: &[
            "Reproduce the failing behavior first.",
            "Patch the narrow root cause.",
            "Keep the regression test close to the bug.",
        ],
    },
    TaskTemplate {
        name: "red-green-refactor",
        acceptance: &[
            "A failing test describes the desired behavior.",
            "The test passes after the implementation.",
            "The final code is refactored without changing the tested behavior.",
        ],
        guidance: &[
            "Write the smallest meaningful failing test.",
            "Make it pass with the simplest implementation.",
            "Refactor only after the test is green.",
        ],
    },
    TaskTemplate {
        name: "docs",
        acceptance: &[
            "The documented command or workflow matches current behavior.",
            "Examples are concise and runnable or clearly illustrative.",
            "Related index, changelog, or roadmap entries are updated when appropriate.",
        ],
        guidance: &[
            "Verify the current behavior before writing docs.",
            "Prefer concise examples over broad explanation.",
            "Check formatting and public-safe wording.",
        ],
    },
    TaskTemplate {
        name: "security-follow-up",
        acceptance: &[
            "The finding or risk is clearly described without exposing sensitive material.",
            "The mitigation is implemented or a bounded follow-up is documented.",
            "Verification evidence is captured with secrets redacted.",
        ],
        guidance: &[
            "Preserve redaction and avoid copying sensitive evidence.",
            "Prefer the narrowest mitigation that removes the risk.",
            "Document any remaining manual validation or follow-up.",
        ],
    },
];

pub fn lookup_template(name: &str) -> Option<&'static TaskTemplate> {
    TASK_TEMPLATES.iter().find(|t| t.name == name)
}

fn edge_error(reason: &str, message: impl Into<String>) -> WorkError {
    WorkError::new(ErrorKind::Edge, reason, message, 2)
}

fn task_error(reason: &str, message: impl Into<String>, exit_code: i32) -> WorkError {
    WorkError::new(ErrorKind::Task, reason, message, exit_code)
}

/// Python's `str.casefold` for lowercase mappings, sharp s, long s, final sigma,
/// micro sign and Latin ligatures (same scope as the rails path casefold).
fn casefold(text: &str) -> String {
    let mut folded = String::with_capacity(text.len());
    for lower in text.chars().flat_map(char::to_lowercase) {
        match lower {
            'ß' => folded.push_str("ss"),
            'ſ' => folded.push('s'),
            'ς' => folded.push('σ'),
            '\u{b5}' => folded.push('\u{3bc}'),
            '\u{149}' => folded.push_str("\u{2bc}n"),
            '\u{fb00}' => folded.push_str("ff"),
            '\u{fb01}' => folded.push_str("fi"),
            '\u{fb02}' => folded.push_str("fl"),
            '\u{fb03}' => folded.push_str("ffi"),
            '\u{fb04}' => folded.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => folded.push_str("st"),
            _ => folded.push(lower),
        }
    }
    folded
}

/// `import_model._task_text_key`: `" ".join(text.casefold().split())`.
pub fn task_text_key(text: &str) -> String {
    casefold(text)
        .split(crate::json::py_is_space)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `helpers._slug`: lowercase ASCII alphanumeric slug, max 48 chars, fallback `"work-session"`.
pub fn slug(text: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in text.to_lowercase().chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            prev_dash = false;
        } else if !out.is_empty() && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    let capped = if trimmed.len() > 48 {
        trimmed[..48].trim_matches('-')
    } else {
        trimmed
    };
    if capped.is_empty() {
        "work-session".to_string()
    } else {
        capped.to_string()
    }
}

/// `import_model._normalize_task_type`.
pub fn normalize_task_type(value: Option<&str>) -> &'static str {
    let Some(raw) = value else {
        return "task";
    };
    let trimmed = py_strip(raw);
    TASK_TYPES
        .iter()
        .copied()
        .find(|&kind| kind == trimmed)
        .unwrap_or("task")
}

/// `import_model._normalize_task_priority`.
pub fn normalize_task_priority(value: Option<&str>) -> &'static str {
    let Some(raw) = value else {
        return "normal";
    };
    let trimmed = py_strip(raw);
    TASK_PRIORITIES
        .iter()
        .copied()
        .find(|&prio| prio == trimmed)
        .unwrap_or("normal")
}

/// `import_model._normalize_seat_class`.
pub fn normalize_seat_class(value: Option<&Value>) -> Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(raw)) => {
            let trimmed = py_strip(raw);
            if trimmed.is_empty() {
                return Ok(None);
            }
            if TASK_SEAT_CLASSES.contains(&trimmed) {
                Ok(Some(trimmed.to_string()))
            } else {
                Err(task_error(
                    "invalid_seat_class",
                    format!(
                        "seat_class must be one of: {}",
                        TASK_SEAT_CLASSES.join(", ")
                    ),
                    2,
                ))
            }
        }
        Some(_) => Err(task_error(
            "invalid_seat_class",
            format!(
                "seat_class must be one of: {}",
                TASK_SEAT_CLASSES.join(", ")
            ),
            2,
        )),
    }
}

/// `import_model._normalize_spend_by`.
pub fn normalize_spend_by(value: Option<&Value>) -> Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(raw)) => {
            let trimmed = py_strip(raw);
            if trimmed.is_empty() {
                return Ok(None);
            }
            if Timestamp::parse_iso(trimmed).is_some() {
                Ok(Some(trimmed.to_string()))
            } else {
                Err(task_error(
                    "invalid_spend_by",
                    "spend_by must be an ISO-8601 date or datetime",
                    2,
                ))
            }
        }
        Some(_) => Err(task_error(
            "invalid_spend_by",
            "spend_by must be an ISO-8601 date or datetime",
            2,
        )),
    }
}

/// `import_model._sanitize_dispatch_metadata`.
pub fn sanitize_dispatch_metadata(mut metadata: Map) -> Result<Map> {
    if let Some(raw) = metadata.get("seat_class").cloned() {
        match normalize_seat_class(Some(&raw))? {
            Some(seat) => {
                metadata.insert("seat_class".into(), Value::str(seat));
            }
            None => {
                metadata.remove("seat_class");
            }
        }
    }
    if let Some(raw) = metadata.get("spend_by").cloned() {
        match normalize_spend_by(Some(&raw))? {
            Some(spend) => {
                metadata.insert("spend_by".into(), Value::str(spend));
            }
            None => {
                metadata.remove("spend_by");
            }
        }
    }
    Ok(metadata)
}

/// `import_model._normalize_acceptance`.
pub fn normalize_acceptance(values: &[String]) -> Vec<String> {
    let mut accepted = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in values {
        let text = py_strip(raw);
        if text.is_empty() {
            continue;
        }
        let key = task_text_key(text);
        if seen.insert(key) {
            accepted.push(text.to_string());
        }
    }
    accepted
}

/// `import_model._combined_acceptance`.
pub fn combined_acceptance(template: Option<&str>, explicit: &[String]) -> Vec<String> {
    let mut combined = Vec::new();
    if let Some(name) = template {
        if let Some(tpl) = lookup_template(name) {
            combined.extend(tpl.acceptance.iter().map(|s| (*s).to_string()));
        }
    }
    combined.extend(explicit.iter().cloned());
    normalize_acceptance(&combined)
}

/// `import_model._task_acceptance`.
pub fn task_acceptance(task: &Value) -> Vec<String> {
    let raw = task.get("acceptance").or_else(|| {
        task.get("metadata")
            .and_then(Value::as_object)
            .and_then(|m| m.get("acceptance"))
    });
    match raw {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let strings: Vec<String> = items.iter().map(Value::py_str).collect();
            normalize_acceptance(&strings)
        }
        Some(other) => normalize_acceptance(&[other.py_str()]),
    }
}

/// `import_model._dispatch_annotations`: project valid `seat_class` and `spend_by` from task metadata.
pub fn dispatch_annotations(task: &Value) -> (Option<String>, Option<String>) {
    let Some(metadata) = task.get("metadata").and_then(Value::as_object) else {
        return (None, None);
    };
    let seat_class = metadata
        .get("seat_class")
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|s| TASK_SEAT_CLASSES.contains(s))
        .map(str::to_string);
    let spend_by = metadata
        .get("spend_by")
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|s| Timestamp::parse_iso(s).is_some())
        .map(str::to_string);
    (seat_class, spend_by)
}

/// `footprint.is_safe_footprint_path`.
fn is_safe_footprint_path(value: &str) -> bool {
    let text = py_strip(value);
    if text.is_empty()
        || text.starts_with('/')
        || text.starts_with('\\')
        || text.starts_with("\\\\")
        || text.starts_with("//")
    {
        return false;
    }
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        return false;
    }
    let normalized = text.replace('\\', "/");
    let normalized = normalized.strip_prefix("./").unwrap_or(&normalized);
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        return false;
    }
    !parts.contains(&"..")
}

fn unique_footprint_strings(value: Option<&Value>) -> Vec<String> {
    let Some(value) = value else {
        return Vec::new();
    };
    let raw_items: Vec<&Value> = match value {
        Value::Str(_) => vec![value],
        Value::Array(items) => items.iter().collect(),
        _ => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for item in raw_items {
        let Some(text) = item.as_str() else {
            continue;
        };
        let trimmed = py_strip(text);
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
            if out.len() >= MAX_FOOTPRINT_ENTRIES {
                break;
            }
        }
    }
    out
}

/// `footprint.normalize_footprint`.
fn normalize_footprint(raw: Option<&Value>, phase: Option<&str>) -> Map {
    let files: Vec<String> = unique_footprint_strings(raw.and_then(|v| v.get("files")))
        .into_iter()
        .filter(|p| is_safe_footprint_path(p))
        .collect();
    let symbols_val = raw.and_then(|v| {
        if v.as_object()
            .is_some_and(|map| map.contains_key("symbol_ids"))
        {
            v.get("symbol_ids")
        } else {
            v.get("symbols")
        }
    });
    let symbol_ids = unique_footprint_strings(symbols_val);
    let snapshot_hash = match raw.and_then(|v| v.get("snapshot_hash")) {
        None | Some(Value::Null) => String::new(),
        Some(v) => v.py_str(),
    };
    let resolved_phase = phase
        .or_else(|| raw.and_then(|v| v.get("phase")).and_then(Value::as_str))
        .filter(|p| FOOTPRINT_PHASES.contains(p))
        .unwrap_or(FOOTPRINT_PHASE_PREDICTED);
    let mut map = Map::new();
    map.insert("files".into(), json::string_array(files));
    map.insert("symbol_ids".into(), json::string_array(symbol_ids));
    map.insert("snapshot_hash".into(), Value::str(snapshot_hash));
    map.insert("phase".into(), Value::str(resolved_phase));
    map
}

/// `footprint.empty_predicted`.
fn empty_predicted_footprint(reason: &str) -> Value {
    let mut map = normalize_footprint(None, Some(FOOTPRINT_PHASE_PREDICTED));
    map.insert("degraded".into(), Value::Bool(true));
    map.insert("degraded_reason".into(), Value::str(reason));
    Value::Object(map)
}

/// `footprint.set_task_footprint`.
fn set_task_footprint(task: &mut Value, footprint: &Value) -> Value {
    let phase = footprint
        .get("phase")
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .unwrap_or(FOOTPRINT_PHASE_PREDICTED);
    let mut normalized = normalize_footprint(Some(footprint), Some(phase));
    if matches!(footprint.get("degraded"), Some(Value::Bool(true)))
        && normalized.get("phase").and_then(Value::as_str) == Some(FOOTPRINT_PHASE_PREDICTED)
    {
        normalized.insert("degraded".into(), Value::Bool(true));
        if let Some(reason) = footprint
            .get("degraded_reason")
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|r| !r.is_empty())
        {
            normalized.insert("degraded_reason".into(), Value::str(reason));
        }
    }
    let normalized_val = Value::Object(normalized);
    if let Some(obj) = task.as_object_mut() {
        let mut metadata = obj
            .get("metadata")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        metadata.insert("footprint".into(), normalized_val.clone());
        obj.insert("metadata".into(), Value::Object(metadata));
    }
    normalized_val
}

/// Reconcile a task's prior footprint at completion time (without live code-graph delta).
fn reconcile_task_footprint(task: &mut Value) -> Value {
    let prior = task
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|m| m.get("footprint"))
        .cloned();
    let reconciled = Value::Object(normalize_footprint(
        prior.as_ref(),
        Some(FOOTPRINT_PHASE_RECONCILED),
    ));
    set_task_footprint(task, &reconciled)
}

/// `edges._normalize_edge_type`.
pub fn normalize_edge_type(value: &Value) -> Result<String> {
    if let Some(raw) = value.as_str() {
        let trimmed = py_strip(raw);
        if EDGE_TYPES.contains(&trimmed) {
            return Ok(trimmed.to_string());
        }
    }
    Err(edge_error(
        REASON_UNKNOWN_EDGE_TYPE,
        format!(
            "unknown edge type: {} (expected one of: {})",
            value.py_repr(),
            EDGE_TYPES.join(", ")
        ),
    )
    .with("edge_type", value.clone()))
}

/// A dependency edge proposed at task-creation time (`source` or `target` may be `"self"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedEdge {
    pub edge_type: String,
    pub source: String,
    pub target: String,
}

/// `edges.parse_deps_spec`: parse `type:other_id` entries for a newly created task.
pub fn parse_deps_spec(specs: &[String], new_task_id: &str) -> Result<Vec<ProposedEdge>> {
    let mut proposed = Vec::new();
    for raw in specs {
        let text = py_strip(raw);
        if text.is_empty() {
            continue;
        }
        let Some((raw_type, raw_other)) = text.split_once(':') else {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("invalid --deps entry (expected type:id): {raw}"),
            )
            .with("entry", raw.as_str()));
        };
        let edge_type = normalize_edge_type(&Value::str(raw_type))?;
        let other = py_strip(raw_other);
        if other.is_empty() {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("invalid --deps entry (missing id): {raw}"),
            )
            .with("entry", raw.as_str()));
        }
        let (source, target) = if edge_type == "discovered-from" {
            (new_task_id.to_string(), other.to_string())
        } else {
            // blocks and parent-child: other -> new_task_id
            (other.to_string(), new_task_id.to_string())
        };
        proposed.push(ProposedEdge {
            edge_type,
            source,
            target,
        });
    }
    Ok(proposed)
}

/// `edges.add_edge_to_ledger`: validate, check cycles, dedupe, and add an edge.
pub fn add_edge_to_ledger(
    ledger: &mut Ledger,
    source: &str,
    target: &str,
    edge_type: &str,
    allow_missing: bool,
) -> Result<(Edge, bool)> {
    let normalized_type = normalize_edge_type(&Value::str(edge_type))?;
    if source == target {
        return Err(edge_error(REASON_SELF_EDGE, "self-edge rejected")
            .with("source", source)
            .with("target", target));
    }
    if !allow_missing {
        let tasks = ledger.task_map();
        if !tasks.contains(source) {
            return Err(edge_error(
                REASON_UNKNOWN_SOURCE,
                format!("unknown source task: {source}"),
            )
            .with("source", source));
        }
        if !tasks.contains(target) {
            return Err(edge_error(
                REASON_UNKNOWN_TARGET,
                format!("unknown target task: {target}"),
            )
            .with("target", target));
        }
    }
    let mut edges = ledger.edges();
    if let Some(existing) = edges
        .iter()
        .find(|e| e.source == source && e.target == target && e.edge_type == normalized_type)
    {
        return Ok((existing.clone(), false));
    }
    if normalized_type == "blocks" || normalized_type == "parent-child" {
        let mut tentative = Vec::with_capacity(edges.len() + 1);
        tentative.push(Edge {
            source: source.to_string(),
            target: target.to_string(),
            edge_type: normalized_type.clone(),
            id: None,
            created_at: None,
        });
        tentative.extend(edges.iter().cloned());
        let cycles = find_readiness_cycles(&tentative);
        if !cycles.is_empty() {
            return Err(
                edge_error(REASON_DEPENDENCY_CYCLE, "dependency cycle rejected")
                    .with(
                        "cycles",
                        Value::Array(cycles.iter().map(|c| c.to_json()).collect()),
                    )
                    .with("source", source)
                    .with("target", target)
                    .with("type", normalized_type.as_str()),
            );
        }
    }
    let edge = Edge {
        id: Some(format!("edge-{}", &uuid4_hex()[..10])),
        source: source.to_string(),
        target: target.to_string(),
        edge_type: normalized_type,
        created_at: Some(Timestamp::now().isoformat()),
    };
    edges.push(edge.clone());
    let normalized = normalize_edges(Some(&Value::Array(
        edges.iter().map(Edge::to_json).collect(),
    )));
    ledger.set_edges(&normalized);
    Ok((edge, true))
}

/// `edges.remove_edge_from_ledger`.
pub fn remove_edge_from_ledger(
    ledger: &mut Ledger,
    edge_id: Option<&str>,
    source: Option<&str>,
    target: Option<&str>,
    edge_type: Option<&str>,
) -> Vec<Edge> {
    let edges = ledger.edges();
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    let edge_id = edge_id.filter(|s| !s.is_empty());
    let source = source.filter(|s| !s.is_empty());
    let target = target.filter(|s| !s.is_empty());
    let edge_type = edge_type.filter(|s| !s.is_empty());
    for edge in edges {
        let matched = if let Some(id) = edge_id {
            edge.id.as_deref() == Some(id)
        } else if let (Some(src), Some(tgt), Some(kind)) = (source, target, edge_type) {
            edge.source == src && edge.target == tgt && edge.edge_type == kind
        } else {
            false
        };
        if matched {
            removed.push(edge);
        } else {
            kept.push(edge);
        }
    }
    ledger.set_edges(&kept);
    removed
}

/// `edges.edges_for_task`.
pub fn edges_for_task(ledger: &Ledger, task_id: &str) -> Vec<Edge> {
    ledger
        .edges()
        .into_iter()
        .filter(|e| e.source == task_id || e.target == task_id)
        .collect()
}

/// Build a normalized v2 task object (`tasks_plans._make_task`).
#[allow(clippy::too_many_arguments)]
pub fn make_task(
    text: &str,
    source: &str,
    metadata: Option<Map>,
    task_type: &str,
    priority: &str,
    acceptance: &[String],
    template: Option<&str>,
) -> Result<Value> {
    let now = Timestamp::now();
    let created = now.isoformat();
    let id = format!("{}-{}-{}", now.compact(), slug(text), &uuid4_hex()[..6]);
    let mut map = Map::new();
    map.insert("id".into(), Value::str(id));
    map.insert("text".into(), Value::str(text));
    map.insert("status".into(), Value::str("pending"));
    map.insert("source".into(), Value::str(source));
    map.insert(
        "type".into(),
        Value::str(normalize_task_type(Some(task_type))),
    );
    map.insert(
        "priority".into(),
        Value::str(normalize_task_priority(Some(priority))),
    );
    map.insert(
        "acceptance".into(),
        json::string_array(normalize_acceptance(acceptance)),
    );
    map.insert("created_at".into(), Value::str(created.clone()));
    map.insert("updated_at".into(), Value::str(created));
    if let Some(tpl) = template.filter(|t| !t.is_empty()) {
        map.insert("template".into(), Value::str(tpl));
    }
    if let Some(meta) = metadata.filter(|m| !m.is_empty()) {
        let cleaned = sanitize_dispatch_metadata(meta)?;
        map.insert("metadata".into(), Value::Object(cleaned));
    }
    Ok(Value::Object(map))
}

/// Arguments for adding a single task (`tasks_plans._add_task`).
#[derive(Debug, Clone)]
pub struct AddTaskArgs {
    pub text: String,
    pub source: String,
    pub metadata: Option<Map>,
    pub task_type: String,
    pub priority: String,
    pub acceptance: Vec<String>,
    pub template: Option<String>,
    pub dedupe: bool,
    pub proposed_edges: Vec<ProposedEdge>,
}

impl Default for AddTaskArgs {
    fn default() -> Self {
        Self {
            text: String::new(),
            source: "manual".to_string(),
            metadata: None,
            task_type: "task".to_string(),
            priority: "normal".to_string(),
            acceptance: Vec::new(),
            template: None,
            dedupe: true,
            proposed_edges: Vec::new(),
        }
    }
}

/// Outcome of `add_task`.
#[derive(Debug, Clone, PartialEq)]
pub struct AddTaskOutcome {
    pub task: Value,
    pub created: bool,
    pub edges: Vec<Edge>,
}

/// Atomically add a task (with optional proposed edges) under the task-ledger lock.
pub fn add_task(workspace: &Workspace, args: &AddTaskArgs) -> Result<AddTaskOutcome> {
    let mut session = LedgerSession::begin(workspace)?;
    if args.dedupe {
        let wanted = task_text_key(&args.text);
        if !wanted.is_empty() {
            for existing in session.ledger.tasks() {
                if existing.as_object().is_none() {
                    continue;
                }
                let status = match existing.get("status") {
                    None => "pending",
                    Some(Value::Str(status)) => status.as_str(),
                    Some(_) => continue,
                };
                if status != "pending" {
                    continue;
                }
                let existing_text = existing
                    .get("text")
                    .filter(|v| v.is_truthy())
                    .map(Value::py_str)
                    .unwrap_or_default();
                if task_text_key(&existing_text) == wanted {
                    let task_id = existing.get("id").map(Value::py_str).unwrap_or_default();
                    let edges = edges_for_task(&session.ledger, &task_id);
                    return Ok(AddTaskOutcome {
                        task: existing.clone(),
                        created: false,
                        edges,
                    });
                }
            }
        }
    }

    let mut task = make_task(
        &args.text,
        &args.source,
        args.metadata.clone(),
        &args.task_type,
        &args.priority,
        &args.acceptance,
        args.template.as_deref(),
    )?;
    set_task_footprint(
        &mut task,
        &empty_predicted_footprint("code graph unavailable"),
    );
    let task_id = task.get("id").map(Value::py_str).unwrap_or_default();

    let task_count = session.ledger.tasks().len();
    let edges_before = session.ledger.edges();
    session.ledger.tasks_mut().push(task);

    let mut created_edges = Vec::new();
    for proposal in &args.proposed_edges {
        let source_id = if proposal.source.is_empty() || proposal.source == "self" {
            task_id.as_str()
        } else {
            proposal.source.as_str()
        };
        let target_id = if proposal.target.is_empty() || proposal.target == "self" {
            task_id.as_str()
        } else {
            proposal.target.as_str()
        };
        match add_edge_to_ledger(
            &mut session.ledger,
            source_id,
            target_id,
            &proposal.edge_type,
            false,
        ) {
            Ok((edge, _)) => created_edges.push(edge),
            Err(err) => {
                session.ledger.tasks_mut().truncate(task_count);
                session.ledger.set_edges(&edges_before);
                return Err(err);
            }
        }
    }

    if !created_edges.is_empty() {
        let edge_vals: Vec<Value> = created_edges.iter().map(Edge::to_json).collect();
        if let Some(last) = session.ledger.tasks_mut().last_mut() {
            if let Some(obj) = last.as_object_mut() {
                obj.insert("edges".into(), Value::Array(edge_vals));
            }
        }
    }

    let final_task = session
        .ledger
        .tasks()
        .last()
        .cloned()
        .expect("task was just appended");
    let task_edges = edges_for_task(&session.ledger, &task_id);
    session.commit()?;
    Ok(AddTaskOutcome {
        task: final_task,
        created: true,
        edges: task_edges,
    })
}

/// A validated node from a `--graph` plan JSON file.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphPlanNode {
    pub key: String,
    pub text: String,
    pub task_type: String,
    pub priority: String,
    pub acceptance: Vec<String>,
    pub template: Option<String>,
    pub source: String,
    pub metadata: Option<Map>,
}

impl GraphPlanNode {
    pub fn to_json(&self) -> Value {
        object([
            ("key", Value::str(self.key.clone())),
            ("text", Value::str(self.text.clone())),
            ("type", Value::str(self.task_type.clone())),
            ("priority", Value::str(self.priority.clone())),
            (
                "acceptance",
                json::string_array(self.acceptance.iter().cloned()),
            ),
            (
                "template",
                self.template
                    .as_ref()
                    .map_or(Value::Null, |t| Value::str(t.clone())),
            ),
            ("source", Value::str(self.source.clone())),
            (
                "metadata",
                self.metadata
                    .as_ref()
                    .map_or(Value::Null, |m| Value::Object(m.clone())),
            ),
        ])
    }
}

/// A validated edge from a `--graph` plan JSON file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphPlanEdge {
    pub source: String,
    pub target: String,
    pub edge_type: String,
}

impl GraphPlanEdge {
    pub fn to_json(&self) -> Value {
        object([
            ("source", Value::str(self.source.clone())),
            ("target", Value::str(self.target.clone())),
            ("type", Value::str(self.edge_type.clone())),
        ])
    }
}

/// `edges.validate_graph_plan`: validate a bulk graph plan before allocating ids.
pub fn validate_graph_plan(
    plan: &Value,
) -> Result<(Vec<GraphPlanNode>, Vec<GraphPlanEdge>, Vec<String>)> {
    let Some(root) = plan.as_object() else {
        return Err(edge_error(
            REASON_INVALID_GRAPH,
            "graph plan must be a JSON object",
        ));
    };

    const KNOWN_TOP: [&str; 3] = ["nodes", "edges", "tasks"];
    let mut warnings: Vec<String> = root
        .keys()
        .filter(|k| !KNOWN_TOP.contains(&k.as_str()))
        .map(|k| format!("unknown field: {k}"))
        .collect();

    let raw_nodes = match root.get("nodes") {
        None | Some(Value::Null) => root.get("tasks"),
        other => other,
    };
    let Some(raw_nodes) = raw_nodes
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
    else {
        return Err(edge_error(
            REASON_INVALID_GRAPH,
            "graph plan requires a non-empty nodes array",
        ));
    };

    const KNOWN_NODE_FIELDS: [&str; 8] = [
        "key",
        "text",
        "type",
        "priority",
        "acceptance",
        "template",
        "source",
        "metadata",
    ];
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    let mut keys = BTreeSet::new();
    for (index, raw) in raw_nodes.iter().enumerate() {
        let Some(obj) = raw.as_object() else {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("graph node {index} must be an object"),
            )
            .with("index", index));
        };
        for field in obj.keys() {
            if !KNOWN_NODE_FIELDS.contains(&field.as_str()) {
                warnings.push(format!("unknown node field: {field}"));
            }
        }
        let Some(key) = obj
            .get("key")
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|k| !k.is_empty())
        else {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("graph node {index} missing key"),
            )
            .with("index", index));
        };
        if !keys.insert(key.to_string()) {
            return Err(edge_error(
                REASON_DUPLICATE_NODE_KEY,
                format!("duplicate node key: {key}"),
            )
            .with("key", key));
        }
        let Some(text) = obj
            .get("text")
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|t| !t.is_empty())
        else {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("graph node {} missing text", Value::str(key).py_repr()),
            )
            .with("key", key));
        };
        let acceptance = obj
            .get("acceptance")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(Value::py_str).collect())
            .unwrap_or_default();
        let metadata = match obj.get("metadata").and_then(Value::as_object) {
            Some(meta) => Some(sanitize_dispatch_metadata(meta.clone())?),
            None => None,
        };
        nodes.push(GraphPlanNode {
            key: key.to_string(),
            text: text.to_string(),
            task_type: obj
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("task")
                .to_string(),
            priority: obj
                .get("priority")
                .and_then(Value::as_str)
                .unwrap_or("normal")
                .to_string(),
            acceptance,
            template: obj
                .get("template")
                .and_then(Value::as_str)
                .map(str::to_string),
            source: obj
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("graph")
                .to_string(),
            metadata,
        });
    }

    let raw_edges = match root.get("edges") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                "graph plan edges must be an array",
            ));
        }
    };

    const KNOWN_EDGE_FIELDS: [&str; 3] = ["source", "target", "type"];
    let mut plan_edges = Vec::with_capacity(raw_edges.len());
    for (index, raw) in raw_edges.iter().enumerate() {
        let Some(obj) = raw.as_object() else {
            return Err(edge_error(
                REASON_INVALID_GRAPH,
                format!("graph edge {index} must be an object"),
            )
            .with("index", index));
        };
        for field in obj.keys() {
            if !KNOWN_EDGE_FIELDS.contains(&field.as_str()) {
                warnings.push(format!("unknown edge field: {field}"));
            }
        }
        let raw_source = obj.get("source").cloned().unwrap_or(Value::Null);
        let Some(source) = raw_source
            .as_str()
            .map(py_strip)
            .filter(|s| keys.contains(*s))
        else {
            return Err(edge_error(
                REASON_UNKNOWN_NODE_REF,
                format!(
                    "graph edge {index} references unknown source: {}",
                    raw_source.py_repr()
                ),
            )
            .with("index", index)
            .with("source", raw_source));
        };
        let raw_target = obj.get("target").cloned().unwrap_or(Value::Null);
        let Some(target) = raw_target
            .as_str()
            .map(py_strip)
            .filter(|t| keys.contains(*t))
        else {
            return Err(edge_error(
                REASON_UNKNOWN_NODE_REF,
                format!(
                    "graph edge {index} references unknown target: {}",
                    raw_target.py_repr()
                ),
            )
            .with("index", index)
            .with("target", raw_target));
        };
        let edge_type = normalize_edge_type(obj.get("type").unwrap_or(&Value::Null))?;
        if source == target {
            return Err(edge_error(
                REASON_SELF_EDGE,
                format!("graph edge {index} is a self-edge"),
            )
            .with("index", index)
            .with("source", source));
        }
        plan_edges.push(GraphPlanEdge {
            source: source.to_string(),
            target: target.to_string(),
            edge_type,
        });
    }

    let check_edges: Vec<Edge> = plan_edges
        .iter()
        .map(|e| Edge {
            source: e.source.clone(),
            target: e.target.clone(),
            edge_type: e.edge_type.clone(),
            id: None,
            created_at: None,
        })
        .collect();
    let cycles = find_readiness_cycles(&check_edges);
    if !cycles.is_empty() {
        return Err(edge_error(
            REASON_DEPENDENCY_CYCLE,
            "dependency cycle rejected in graph plan",
        )
        .with(
            "cycles",
            Value::Array(cycles.iter().map(|c| c.to_json()).collect()),
        ));
    }

    Ok((nodes, plan_edges, warnings))
}

/// Outcome of `apply_graph_plan`.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphPlanOutcome {
    pub dry_run: bool,
    pub key_map: BTreeMap<String, Option<String>>,
    pub nodes: Option<Vec<GraphPlanNode>>,
    pub tasks: Option<Vec<Value>>,
    pub edges: Vec<Value>,
    pub warnings: Vec<String>,
}

impl GraphPlanOutcome {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("dry_run".into(), Value::Bool(self.dry_run));
        let mut km = Map::new();
        for (k, v) in &self.key_map {
            km.insert(
                k.clone(),
                v.as_ref().map_or(Value::Null, |id| Value::str(id.clone())),
            );
        }
        map.insert("key_map".into(), Value::Object(km));
        if let Some(nodes) = &self.nodes {
            map.insert(
                "nodes".into(),
                Value::Array(nodes.iter().map(GraphPlanNode::to_json).collect()),
            );
        }
        if let Some(tasks) = &self.tasks {
            map.insert("tasks".into(), Value::Array(tasks.clone()));
        }
        map.insert("edges".into(), Value::Array(self.edges.clone()));
        map.insert(
            "warnings".into(),
            json::string_array(self.warnings.iter().cloned()),
        );
        Value::Object(map)
    }
}

/// `tasks_plans._apply_graph_plan`: validate and atomically materialize a graph plan.
pub fn apply_graph_plan(
    workspace: &Workspace,
    plan: &Value,
    dry_run: bool,
) -> Result<GraphPlanOutcome> {
    let (nodes, plan_edges, warnings) = validate_graph_plan(plan)?;
    if dry_run {
        let key_map = nodes.iter().map(|n| (n.key.clone(), None)).collect();
        let edges = plan_edges.iter().map(GraphPlanEdge::to_json).collect();
        return Ok(GraphPlanOutcome {
            dry_run: true,
            key_map,
            nodes: Some(nodes),
            tasks: None,
            edges,
            warnings,
        });
    }

    let mut session = LedgerSession::begin(workspace)?;
    let (nodes, plan_edges, warnings) = validate_graph_plan(plan)?;
    let mut key_map: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut created_tasks: Vec<Value> = Vec::with_capacity(nodes.len());
    for node in &nodes {
        let mut task = make_task(
            &node.text,
            &node.source,
            node.metadata.clone(),
            &node.task_type,
            &node.priority,
            &node.acceptance,
            node.template.as_deref(),
        )?;
        set_task_footprint(
            &mut task,
            &empty_predicted_footprint("code graph unavailable"),
        );
        let id = task.get("id").map(Value::py_str).unwrap_or_default();
        session.ledger.tasks_mut().push(task.clone());
        key_map.insert(node.key.clone(), Some(id));
        created_tasks.push(task);
    }

    let mut created_edges: Vec<Value> = Vec::with_capacity(plan_edges.len());
    for plan_edge in &plan_edges {
        let source = key_map
            .get(&plan_edge.source)
            .and_then(|v| v.as_deref())
            .expect("validated source key");
        let target = key_map
            .get(&plan_edge.target)
            .and_then(|v| v.as_deref())
            .expect("validated target key");
        let (edge, _) = add_edge_to_ledger(
            &mut session.ledger,
            source,
            target,
            &plan_edge.edge_type,
            false,
        )?;
        created_edges.push(edge.to_json());
    }

    let cycles = find_readiness_cycles(&session.ledger.edges());
    if !cycles.is_empty() {
        return Err(edge_error(
            REASON_DEPENDENCY_CYCLE,
            "dependency cycle rejected after graph materialization",
        )
        .with(
            "cycles",
            Value::Array(cycles.iter().map(|c| c.to_json()).collect()),
        ));
    }

    session.commit()?;
    Ok(GraphPlanOutcome {
        dry_run: false,
        key_map,
        nodes: None,
        tasks: Some(created_tasks),
        edges: created_edges,
        warnings,
    })
}

/// Outcome of `complete_task` (`task_ops.task_done`).
#[derive(Debug, Clone, PartialEq)]
pub struct TaskDoneOutcome {
    pub task_id: String,
    pub status: String,
    pub newly_unblocked: Vec<ReadyTask>,
    pub completable_parents: Vec<CompletableParent>,
    pub forced: bool,
    pub footprint: Option<Value>,
}

impl TaskDoneOutcome {
    pub fn to_json(&self) -> Value {
        object([
            ("task", Value::str(self.task_id.clone())),
            ("status", Value::str(self.status.clone())),
            (
                "newly_unblocked",
                Value::Array(
                    self.newly_unblocked
                        .iter()
                        .map(ReadyTask::to_json)
                        .collect(),
                ),
            ),
            (
                "completable_parents",
                Value::Array(
                    self.completable_parents
                        .iter()
                        .map(CompletableParent::to_json)
                        .collect(),
                ),
            ),
            ("forced", Value::Bool(self.forced)),
            ("footprint", self.footprint.clone().unwrap_or(Value::Null)),
        ])
    }
}

/// Atomically mark a task `done` under the task-ledger lock (`task_ops.task_done`).
pub fn complete_task(workspace: &Workspace, task_id: &str, force: bool) -> Result<TaskDoneOutcome> {
    let mut session = LedgerSession::begin(workspace)?;
    let Some(index) = session.ledger.find_task_index(task_id) else {
        return Err(task_error(
            REASON_TASK_NOT_FOUND,
            format!("task not found: {task_id}"),
            1,
        ));
    };
    let resolved_id = session.ledger.tasks()[index]
        .get("id")
        .map(Value::py_str)
        .unwrap_or_else(|| task_id.to_string());

    let unresolved = unresolved_plan_decisions(workspace, &session.ledger.tasks()[index])?;
    if !unresolved.is_empty() {
        return Err(WorkError::new(
            ErrorKind::PlanDecision,
            plans::REASON_UNRESOLVED_PLAN_DECISIONS,
            decision_gate_message(&unresolved),
            2,
        ));
    }

    let open_children = open_children_for_parent(&session.ledger, &resolved_id);
    if !open_children.is_empty() && !force {
        return Err(
            task_error(REASON_OPEN_CHILDREN, "parent has open children", 2)
                .with("task_id", resolved_id)
                .with(
                    "open_children",
                    Value::Array(open_children.iter().map(OpenChild::to_json).collect()),
                ),
        );
    }

    let now = Timestamp::now().isoformat();
    let footprint = {
        let task = &mut session.ledger.tasks_mut()[index];
        if let Some(obj) = task.as_object_mut() {
            obj.insert("status".into(), Value::str("done"));
            obj.insert("updated_at".into(), Value::str(now.clone()));
            obj.insert("completed_at".into(), Value::str(now));
        }
        reconcile_task_footprint(task)
    };

    let (newly_unblocked, completable_parents) = close_side_effects(&session.ledger, &resolved_id);
    session.commit()?;

    Ok(TaskDoneOutcome {
        task_id: resolved_id,
        status: "done".to_string(),
        newly_unblocked,
        completable_parents,
        forced: !open_children.is_empty() && force,
        footprint: Some(footprint),
    })
}

/// Arguments for `remove_edge` (`task_ops.task_edge_remove`).
#[derive(Debug, Clone, Default)]
pub struct RemoveEdgeArgs {
    pub edge_id: Option<String>,
    pub source: Option<String>,
    pub target: Option<String>,
    pub edge_type: Option<String>,
}

/// Atomically remove matching dependency edge(s) under the task-ledger lock.
pub fn remove_edge(workspace: &Workspace, args: &RemoveEdgeArgs) -> Result<Vec<Edge>> {
    let edge_id = args.edge_id.as_deref().filter(|s| !s.is_empty());
    let source = args.source.as_deref().filter(|s| !s.is_empty());
    let target = args.target.as_deref().filter(|s| !s.is_empty());
    let edge_type = args.edge_type.as_deref().filter(|s| !s.is_empty());

    if edge_id.is_none() && (source.is_none() || target.is_none() || edge_type.is_none()) {
        return Err(edge_error(
            "missing_selector",
            "pass --id or --type with --source and --edge-target",
        ));
    }

    let mut session = LedgerSession::begin(workspace)?;
    let existing_edges = session.ledger.edges();

    let resolved_source: Option<String> = match (edge_id, source) {
        (None, Some(src)) => {
            if existing_edges.iter().any(|e| e.source == src) {
                Some(src.to_string())
            } else {
                let Some(task) = session.ledger.find_task(src) else {
                    return Err(task_error(
                        REASON_UNKNOWN_SOURCE,
                        format!("unknown source task: {src}"),
                        1,
                    ));
                };
                Some(task.get("id").map(Value::py_str).unwrap_or_default())
            }
        }
        (_, other) => other.map(str::to_string),
    };

    let resolved_target: Option<String> = match (edge_id, target) {
        (None, Some(tgt)) => {
            if existing_edges.iter().any(|e| e.target == tgt) {
                Some(tgt.to_string())
            } else {
                let Some(task) = session.ledger.find_task(tgt) else {
                    return Err(task_error(
                        REASON_UNKNOWN_TARGET,
                        format!("unknown target task: {tgt}"),
                        1,
                    ));
                };
                Some(task.get("id").map(Value::py_str).unwrap_or_default())
            }
        }
        (_, other) => other.map(str::to_string),
    };

    let removed = remove_edge_from_ledger(
        &mut session.ledger,
        edge_id,
        resolved_source.as_deref(),
        resolved_target.as_deref(),
        edge_type,
    );
    if removed.is_empty() {
        return Err(task_error(REASON_EDGE_NOT_FOUND, "edge not found", 1));
    }
    session.commit()?;
    Ok(removed)
}
