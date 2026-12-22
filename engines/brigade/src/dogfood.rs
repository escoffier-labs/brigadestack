//! Read side of the dogfood config (`.brigade/dogfood.toml`) and its run artifacts.
//!
//! Mirrors the readers in `src/brigade/dogfood_cmd.py` and `helpers._dogfood_snapshot`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use brigade_memory::fsio::{decode_replace, resolve, universal_newlines};
use brigade_memory::pytext::{Lit, literal_eval, py_lower, py_space, py_splitlines, py_trim};
use brigade_work::fsio::read_json_object;
use brigade_work::json::{Value, object};

use crate::commands::expand_user;
use crate::commands::work_verify_push_gate_hook::py_repr;
use crate::commands::work_verify_run::which_executable;

const CONFIG_REL_PATH: &str = ".brigade/dogfood.toml";
const DEFAULT_HANDOFF_INBOX_REL_PATH: &str = ".codex/memory-handoffs";
/// `agents._ADAPTERS`; `ollama:<model>` is accepted too.
const AGENT_CLIS: [&str; 18] = [
    "adal",
    "aider",
    "amp",
    "antigravity",
    "claude",
    "codex",
    "continue",
    "copilot",
    "crush",
    "cursor",
    "goose",
    "grok",
    "kimi",
    "opencode",
    "openhands",
    "oracle",
    "pi",
    "qwen",
];
const NEXT_LABELS: [&str; 5] = [
    "next practical slice",
    "smallest follow-up slice",
    "next implementation slice",
    "recommended next slice",
    "next step",
];

/// A config value, reduced to the kinds the fields distinguish.
enum Setting {
    None,
    Bool(bool),
    Number(f64),
    Text(String),
    Other,
}

impl From<&toml::Value> for Setting {
    fn from(value: &toml::Value) -> Self {
        match value {
            toml::Value::String(text) => Setting::Text(text.clone()),
            toml::Value::Integer(number) => Setting::Number(*number as f64),
            toml::Value::Float(number) => Setting::Number(*number),
            toml::Value::Boolean(flag) => Setting::Bool(*flag),
            _ => Setting::Other,
        }
    }
}

/// `_parse_toml_value`: the looser values older dogfood configs used.
fn legacy_setting(raw: &str) -> Setting {
    let value = py_trim(raw);
    match value {
        "true" => return Setting::Bool(true),
        "false" => return Setting::Bool(false),
        _ => {}
    }
    let literal = value
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''));
    if let Some(inner) = literal.filter(|inner| !inner.contains('\'')) {
        return Setting::Text(inner.to_string());
    }
    match literal_eval(value) {
        Some(Lit::Str(text)) => Setting::Text(text.text),
        Some(Lit::Int(digits)) => digits.parse().map_or(Setting::Other, Setting::Number),
        Some(Lit::Float(number)) => Setting::Number(number),
        Some(Lit::Bool(flag)) => Setting::Bool(flag),
        Some(Lit::None) => Setting::None,
        Some(Lit::List(_) | Lit::Tuple(_)) => Setting::Other,
        None => value
            .parse()
            .map_or_else(|_| Setting::Text(value.to_string()), Setting::Number),
    }
}

fn read_settings(path: &Path) -> Result<Vec<(String, Setting)>, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let text = String::from_utf8(bytes)
        .map(|text| universal_newlines(&text))
        .map_err(|_| format!("{} is not UTF-8", path.display()))?;
    if let Ok(table) = text.parse::<toml::Table>() {
        return Ok(table
            .iter()
            .map(|(key, value)| (key.clone(), Setting::from(value)))
            .collect());
    }
    let mut settings = Vec::new();
    for (index, raw_line) in py_splitlines(&text).into_iter().enumerate() {
        let line = py_trim(raw_line.split('#').next().unwrap_or_default());
        if line.is_empty() {
            continue;
        }
        let problem = |detail: &str| format!("invalid dogfood config line {}: {detail}", index + 1);
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| problem("expected key = value"))?;
        let key = py_trim(key);
        if key.is_empty() {
            return Err(problem("empty key"));
        }
        settings.push((key.to_string(), legacy_setting(value)));
    }
    Ok(settings)
}

struct Config {
    target: Option<PathBuf>,
    artifacts_dir: Option<PathBuf>,
    handoff: bool,
    handoff_inbox: Option<PathBuf>,
}

fn as_path(value: &Setting, field: &str, base: &Path) -> Result<Option<PathBuf>, String> {
    match value {
        Setting::None => Ok(None),
        Setting::Text(text) if text.is_empty() => Ok(None),
        // `components` drops the `.` segments and repeated separators `pathlib` drops.
        Setting::Text(text) => Ok(Some(
            base.join(expand_user(Path::new(text)))
                .components()
                .collect(),
        )),
        _ => Err(format!("{field} must be a string path")),
    }
}

fn as_bool(value: Option<&Setting>, field: &str, default: bool) -> Result<bool, String> {
    match value {
        None => Ok(default),
        Some(Setting::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("{field} must be true or false")),
    }
}

/// `load_config`, with Python's field order so the first problem reported is the same.
fn load_config(target: &Path) -> Result<Option<Config>, String> {
    let path = config_path(target);
    if !path.is_file() {
        return Ok(None);
    }
    let settings = read_settings(&path)?;
    // The last duplicate wins, as in the dict Python fills.
    let get = |key: &str| {
        settings
            .iter()
            .rev()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    };
    let path_field = |key: &str| as_path(get(key).unwrap_or(&Setting::None), key, target);
    let configured_target = path_field("target")?;
    let artifacts_dir = path_field("artifacts_dir")?;
    match get("agent_cli") {
        None => {}
        Some(Setting::Text(text)) if !py_trim(text).is_empty() => {
            let cli = py_trim(text);
            if !AGENT_CLIS.contains(&cli) && !cli.starts_with("ollama:") {
                return Err(format!("agent_cli is unknown: {}", py_repr(cli)));
            }
        }
        Some(_) => return Err("agent_cli must be a non-empty string".to_string()),
    }
    let handoff = as_bool(get("handoff"), "handoff", true)?;
    let handoff_inbox = path_field("handoff_inbox")?;
    for (field, default) in [("inspect", true), ("native_read_only_sandbox", false)] {
        as_bool(get(field), field, default)?;
    }
    match get("timeout_seconds") {
        None => {}
        Some(Setting::Number(seconds)) if *seconds > 0.0 => {}
        Some(_) => return Err("timeout_seconds must be a positive number".to_string()),
    }
    Ok(Some(Config {
        target: configured_target,
        artifacts_dir,
        handoff,
        handoff_inbox,
    }))
}

fn config_path(target: &Path) -> PathBuf {
    target.join(CONFIG_REL_PATH)
}

/// The newest dogfood run and the next step its report names.
pub(crate) struct Run {
    pub path: PathBuf,
    pub meta: Value,
    /// The next step in `final.txt` alone, which `work status` prints.
    pub final_next: Option<String>,
    /// The next step in `final.txt`, else in `summary.md`.
    pub next: Option<String>,
    pub next_source: Option<&'static str>,
}

/// Dogfood paths, readiness and latest run for one target.
pub(crate) struct Dogfood {
    pub config: PathBuf,
    pub config_exists: bool,
    pub codex: Option<PathBuf>,
    pub target: PathBuf,
    pub artifacts_dir: PathBuf,
    pub handoff_inbox: PathBuf,
    /// The config exists and does not disable handoffs.
    pub handoff_enabled: bool,
    /// An error means the run directory exists but could not be listed.
    pub latest: Result<Option<Run>, String>,
}

impl Dogfood {
    /// The dogfood state of `target`, a resolved directory; an error is why it is not usable.
    pub fn read(target: &Path) -> Result<Dogfood, String> {
        let config = load_config(target)?;
        let configured = config.as_ref().and_then(|config| config.target.as_deref());
        let effective = resolve(configured.unwrap_or(target));
        if !effective.is_dir() {
            return Err(format!(
                "configured target is not a directory: {}",
                effective.display()
            ));
        }
        let handoff_enabled = config.as_ref().is_some_and(|config| config.handoff);
        let (artifacts_dir, inbox) = config.map_or((None, None), |config| {
            (config.artifacts_dir, config.handoff_inbox)
        });
        let artifacts_dir =
            artifacts_dir.unwrap_or_else(|| effective.join(".brigade").join("runs"));
        let path = config_path(target);
        Ok(Dogfood {
            config_exists: path.exists(),
            config: path,
            codex: which_executable("codex", None),
            handoff_inbox: inbox.unwrap_or_else(|| effective.join(DEFAULT_HANDOFF_INBOX_REL_PATH)),
            handoff_enabled,
            latest: latest_run(&artifacts_dir)
                .map_err(|err| format!("cannot list {}: {err}", artifacts_dir.display())),
            target: effective,
            artifacts_dir,
        })
    }

    pub fn ready(&self) -> bool {
        self.config_exists && self.codex.is_some()
    }

    pub fn latest_run(&self) -> Option<&Run> {
        self.latest.as_ref().ok()?.as_ref()
    }

    /// `_dogfood_snapshot`. `latest_run_error` is added, and set when the runs are unknown.
    pub fn to_json(&self) -> Value {
        let path = |path: &Path| Value::str(path.display().to_string());
        let run = self.latest_run();
        let field = |run: &Run, key: &str| run.meta.get(key).cloned().unwrap_or(Value::Null);
        let latest = run.map(|run| {
            object([
                ("path", path(&run.path)),
                ("started_at", field(run, "started_at")),
                ("status", field(run, "status")),
                ("task", field(run, "task")),
            ])
        });
        object([
            ("ready", Value::Bool(self.ready())),
            ("config", path(&self.config)),
            ("config_exists", Value::Bool(self.config_exists)),
            ("target", path(&self.target)),
            ("artifacts_dir", path(&self.artifacts_dir)),
            ("handoff_inbox", path(&self.handoff_inbox)),
            ("latest_run", latest.into()),
            (
                "latest_run_error",
                self.latest.as_ref().err().cloned().into(),
            ),
            ("next", run.and_then(|run| run.next.clone()).into()),
            (
                "next_source",
                run.and_then(|run| run.next_source.map(str::to_string))
                    .into(),
            ),
        ])
    }
}

/// The JSON for a target whose dogfood state could not be read.
pub(crate) fn error_json(error: &str) -> Value {
    object([("ready", Value::Bool(false)), ("error", Value::str(error))])
}

fn latest_run(runs_dir: &Path) -> io::Result<Option<Run>> {
    if !runs_dir.is_dir() {
        return Ok(None);
    }
    let mut latest: Option<(String, PathBuf, Value)> = None;
    for entry in fs::read_dir(runs_dir)? {
        let path = entry?.path();
        let Some(meta) = read_json_object(&path.join("run.json")) else {
            continue;
        };
        let key = meta
            .get("started_at")
            .filter(|value| value.is_truthy())
            .map_or_else(|| dir_name(&path), Value::py_str);
        if latest
            .as_ref()
            .is_none_or(|(best, best_path, _)| (&key, &path) > (best, best_path))
        {
            latest = Some((key, path, meta));
        }
    }
    Ok(latest.map(|(_, path, meta)| {
        let next_in = |name: &str| extract_next_step(&read_report(&path.join(name)));
        let final_next = next_in("final.txt");
        let summary_next = if final_next.is_none() {
            next_in("summary.md")
        } else {
            None
        };
        let next_source = match (&final_next, &summary_next) {
            (Some(_), _) => Some("final"),
            (None, Some(_)) => Some("summary"),
            (None, None) => None,
        };
        Run {
            next: final_next.clone().or(summary_next),
            final_next,
            next_source,
            path,
            meta,
        }
    }))
}

pub(crate) fn dir_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_report(path: &Path) -> String {
    let text = fs::read(path).map(|bytes| decode_replace(&bytes));
    py_trim(&universal_newlines(&text.unwrap_or_default())).to_string()
}

/// `#` to `######` followed by whitespace, as `^\s{0,3}#{1,6}\s+` on stripped text.
fn strip_heading(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches('#');
    let hashes = line.len() - rest.len();
    ((1..=6).contains(&hashes) && rest.starts_with(py_space))
        .then(|| rest.trim_start_matches(py_space))
}

fn clean_next_candidate(line: &str) -> &str {
    let mut cleaned = py_trim(line);
    cleaned = strip_heading(cleaned).unwrap_or(cleaned);
    if let Some(rest) = cleaned.strip_prefix(['-', '*', '+']) {
        if rest.starts_with(py_space) {
            cleaned = rest;
        }
    }
    py_trim(py_trim(cleaned).trim_matches('*'))
}

fn is_placeholder_next(candidate: &str) -> bool {
    matches!(
        py_lower(clean_next_candidate(candidate)).as_str(),
        "(none extracted)" | "none" | "n/a"
    )
}

fn collect_next_block(lines: &[&str]) -> Option<String> {
    let mut collected: Vec<&str> = Vec::new();
    for line in lines.iter().map(|line| py_trim(line)) {
        if line.is_empty() {
            if collected.is_empty() {
                continue;
            }
            break;
        }
        let label = line.ends_with(':') && !line.starts_with(['-', '*', '+']);
        if !collected.is_empty() && (strip_heading(line).is_some() || label) {
            break;
        }
        collected.push(line);
    }
    let rendered = collected.join("\n");
    (!is_placeholder_next(&rendered) && !rendered.is_empty()).then_some(rendered)
}

fn extract_next_step(text: &str) -> Option<String> {
    let lines = py_splitlines(text);
    for (index, line) in lines.iter().enumerate() {
        let stripped = clean_next_candidate(line);
        let lowered = py_lower(stripped);
        if lowered == "next" {
            return collect_next_block(&lines[index + 1..]);
        }
        if NEXT_LABELS.iter().any(|label| lowered.starts_with(label)) {
            let after = stripped
                .split_once(':')
                .map_or("", |(_, after)| py_trim(after));
            if !after.is_empty() {
                return (!is_placeholder_next(after)).then(|| after.to_string());
            }
            return collect_next_block(&lines[index + 1..]);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_step_matches_python() {
        let cases = [
            ("Done.\n\nNext step: Build it.\n", Some("Build it.")),
            (
                "## **Next step**\n\n- one\n- two\n\nother",
                Some("- one\n- two"),
            ),
            ("# Next\nDo it\n## Later\nx", Some("Do it")),
            ("Next\nDo it\nRisks:\nx", Some("Do it")),
            ("Next\n- list:\nmore", Some("- list:\nmore")),
            ("* Recommended next slice: port x", Some("port x")),
            ("Next step:\nNone", None),
            ("Next step: None", None),
            ("Next step: n/a", None),
            ("Next step: (none extracted)", None),
            ("Next step: **None**", None),
            ("Next step: - n/a", None),
            ("Next step:\n- (none extracted)", None),
            ("Next step:\n", None),
            ("Next steps are unclear", None),
            ("#######  next\nx", None),
            ("Next\n***", Some("***")),
            ("nothing here", None),
        ];
        for (text, expected) in cases {
            assert_eq!(extract_next_step(text).as_deref(), expected, "{text:?}");
        }
    }

    #[test]
    fn legacy_values_keep_their_python_kinds() {
        assert!(matches!(legacy_setting(" true "), Setting::Bool(true)));
        assert!(matches!(legacy_setting("False"), Setting::Bool(false)));
        assert!(matches!(legacy_setting("None"), Setting::None));
        assert!(matches!(legacy_setting("12"), Setting::Number(n) if n == 12.0));
        assert!(matches!(legacy_setting("[1]"), Setting::Other));
        assert!(matches!(legacy_setting(r"'D:\a\b'"), Setting::Text(t) if t == r"D:\a\b"));
        assert!(matches!(legacy_setting("./runs"), Setting::Text(t) if t == "./runs"));
    }
}
