//! `brigade guard pr`, `pr-prepare`, `n8n-advisory`, and `n8n-validate`.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::guard::opf::{OpfArgs, resolve_effective_opf, scan_text_with_opf};
use crate::commands::guard::{normalize_newlines, result_to_payload, result_to_text};
use crate::commands::handoff_guard::{ScanOptions, ScanResult, load_cli_policy};
use crate::commands::{expand_user, json_pretty};

const N8N_POLICY_ALIASES: &[(&str, &str)] = &[
    ("openclaw-message", "openclaw-message"),
    ("pr-draft", "pr-draft"),
    ("public-content", "public-content"),
    ("public-repo", "public-repo"),
];

fn default_scan_options() -> ScanOptions {
    ScanOptions {
        scan_frontmatter: false,
        scan_code_blocks: true,
        honor_allow_comments: true,
    }
}

pub fn run_pr_draft(
    target_raw: &str,
    policy_arg: Option<&str>,
    output_arg: Option<&str>,
    report_arg: Option<&str>,
    strict: bool,
    opf_args: &OpfArgs,
) -> CommandOutcome {
    let target = expand_user(Path::new(target_raw));
    let text = match std::fs::read_to_string(&target) {
        Ok(t) => t,
        Err(err) => {
            return CommandOutcome::err(
                2,
                format!("error: cannot read {}: {err}", target.display()),
            );
        }
    };
    let policy_spec = policy_arg.unwrap_or("pr-draft");
    let base = target.parent().unwrap_or_else(|| Path::new("."));
    let policy = match load_cli_policy(base, Some(policy_spec)) {
        Ok(p) => p,
        Err((code, msg)) => return CommandOutcome::err(code, format!("error: {msg}")),
    };
    let effective_opf = match resolve_effective_opf(base, Some(policy_spec), opf_args) {
        Ok(v) => v,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };

    let output_path = match output_arg {
        Some(p) => expand_user(Path::new(p)),
        None => default_pr_output_path(&target),
    };
    let report_path = match report_arg {
        Some(p) => expand_user(Path::new(p)),
        None => default_pr_report_path(&target),
    };

    let normalized = normalize_newlines(&text);
    let (result, redacted) = match scan_text_with_opf(
        &normalized,
        &policy,
        &default_scan_options(),
        &effective_opf,
    ) {
        Ok(r) => r,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };

    if let Err(err) = std::fs::write(&output_path, &redacted) {
        return CommandOutcome::err(
            2,
            format!("error: cannot write {}: {err}", output_path.display()),
        );
    }

    let mut report_val = match result_to_payload(&result) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    report_val.insert("source".to_string(), json!(target.to_string_lossy()));
    report_val.insert("output".to_string(), json!(output_path.to_string_lossy()));
    let report_json = json_pretty(&Value::Object(report_val));
    if let Err(err) = std::fs::write(&report_path, report_json) {
        return CommandOutcome::err(
            2,
            format!("error: cannot write {}: {err}", report_path.display()),
        );
    }

    let mut lines = vec![
        result_to_text(&result, &target.to_string_lossy()),
        format!("sanitized={}", output_path.display()),
        format!("report={}", report_path.display()),
    ];
    if result.blocked && !strict {
        lines.push("advisory=true".to_string());
    }

    CommandOutcome {
        exit_code: if result.blocked && strict { 1 } else { 0 },
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn default_pr_output_path(target: &Path) -> PathBuf {
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("pr-body");
    match target.extension().and_then(|e| e.to_str()) {
        Some(ext) => target.with_file_name(format!("{stem}.public.{ext}")),
        None => {
            let name = target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("pr-body");
            target.with_file_name(format!("{name}.public.md"))
        }
    }
}

fn default_pr_report_path(target: &Path) -> PathBuf {
    let stem = target
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("pr-body");
    target.with_file_name(format!("{stem}.content-guard.json"))
}

fn safe_name(value: &str) -> String {
    let trimmed = value.trim();
    let mut out = String::with_capacity(trimmed.len());
    let mut prev_dash = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    let cleaned = out.trim_matches(|c| c == '.' || c == '-');
    if cleaned.is_empty() {
        "pr-body".to_string()
    } else {
        cleaned.to_string()
    }
}

pub fn prepare_pr_body(
    text: &str,
    source: Option<&Path>,
    policy_spec: &str,
    out_dir: &Path,
    name: &str,
    strict: bool,
    opf_args: &OpfArgs,
) -> Result<(Value, ScanResult), (u8, String)> {
    let safe = safe_name(name);
    let draft_path = out_dir.join(format!("{safe}.draft.md"));
    let public_path = out_dir.join(format!("{safe}.public.md"));
    let report_path = out_dir.join(format!("{safe}.content-guard.json"));

    let base = source
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let policy = load_cli_policy(base, Some(policy_spec))?;
    let effective_opf =
        resolve_effective_opf(base, Some(policy_spec), opf_args).map_err(|msg| (2, msg))?;

    let normalized = normalize_newlines(text);
    let (result, redacted) = scan_text_with_opf(
        &normalized,
        &policy,
        &default_scan_options(),
        &effective_opf,
    )
    .map_err(|e| (2u8, e))?;

    std::fs::create_dir_all(out_dir)
        .map_err(|e| (2u8, format!("cannot create {}: {e}", out_dir.display())))?;
    std::fs::write(&draft_path, text)
        .map_err(|e| (2u8, format!("cannot write {}: {e}", draft_path.display())))?;
    std::fs::write(&public_path, &redacted)
        .map_err(|e| (2u8, format!("cannot write {}: {e}", public_path.display())))?;

    let mut payload = match result_to_payload(&result) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    payload.insert(
        "source".to_string(),
        json!(
            source
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "<stdin>".to_string())
        ),
    );
    payload.insert("draft".to_string(), json!(draft_path.to_string_lossy()));
    payload.insert(
        "sanitized".to_string(),
        json!(public_path.to_string_lossy()),
    );
    payload.insert("report".to_string(), json!(report_path.to_string_lossy()));
    payload.insert(
        "publish_body_file".to_string(),
        json!(public_path.to_string_lossy()),
    );
    payload.insert("advisory".to_string(), json!(result.blocked && !strict));
    payload.insert("strict".to_string(), json!(strict));

    let payload_val = Value::Object(payload);
    let rendered = json_pretty(&payload_val);
    std::fs::write(&report_path, rendered)
        .map_err(|e| (2u8, format!("cannot write {}: {e}", report_path.display())))?;

    Ok((payload_val, result))
}

#[allow(clippy::too_many_arguments)]
pub fn run_pr_prepare(
    target_raw: Option<&str>,
    policy_arg: Option<&str>,
    out_dir_arg: Option<&str>,
    name_arg: Option<&str>,
    strict: bool,
    as_json: bool,
    opf_args: &OpfArgs,
) -> CommandOutcome {
    let (text, source) = match target_raw.filter(|t| !t.is_empty() && *t != "-") {
        Some(raw) => {
            let p = expand_user(Path::new(raw));
            match std::fs::read_to_string(&p) {
                Ok(c) => (c, Some(p)),
                Err(err) => {
                    return CommandOutcome::err(
                        2,
                        format!("error: cannot read {}: {err}", p.display()),
                    );
                }
            }
        }
        None => {
            let mut buf = String::new();
            if let Err(err) = std::io::stdin().read_to_string(&mut buf) {
                return CommandOutcome::err(2, format!("error: cannot read stdin: {err}"));
            }
            (buf, None)
        }
    };

    let out_dir = match out_dir_arg {
        Some(d) => expand_user(Path::new(d)),
        None => PathBuf::from(".content-guard").join("pr-drafts"),
    };
    let default_name = source
        .as_deref()
        .and_then(Path::file_stem)
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("pr-body");

    let (payload, result) = match prepare_pr_body(
        &text,
        source.as_deref(),
        policy_arg.unwrap_or("pr-draft"),
        &out_dir,
        name_arg.unwrap_or(default_name),
        strict,
        opf_args,
    ) {
        Ok(v) => v,
        Err((code, msg)) => return CommandOutcome::err(code, msg),
    };

    let blocked = payload
        .get("blocked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rendered = if as_json {
        json_pretty(&payload)
    } else {
        let src_label = source
            .as_deref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<stdin>".to_string());
        let get_s = |k: &str| payload.get(k).and_then(Value::as_str).unwrap_or("");
        let mut lines = vec![
            result_to_text(&result, &src_label),
            format!("draft={}", get_s("draft")),
            format!("sanitized={}", get_s("sanitized")),
            format!("report={}", get_s("report")),
            format!("publish_body_file={}", get_s("publish_body_file")),
            format!("gh_body_arg=--body-file {}", get_s("publish_body_file")),
        ];
        if blocked && !strict {
            lines.push("advisory=true".to_string());
        }
        lines.join("\n")
    };

    CommandOutcome {
        exit_code: if blocked && strict { 1 } else { 0 },
        stdout: Some(rendered),
        stderr: None,
    }
}

pub fn run_advisory_check(
    request: &Value,
    default_policy_arg: Option<&str>,
    opf_args: &OpfArgs,
) -> Result<Value, String> {
    let Some(obj) = request.as_object() else {
        return Err("stdin JSON must be an object".to_string());
    };
    let Some(text) = obj.get("text").and_then(Value::as_str) else {
        return Err("stdin JSON must include string field 'text'".to_string());
    };
    let policy_value = match obj.get("policy") {
        None | Some(Value::Null) => default_policy_arg.unwrap_or("public-content").to_string(),
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::String(_)) => default_policy_arg.unwrap_or("public-content").to_string(),
        Some(_) => return Err("'policy' must be a string alias or JSON path".to_string()),
    };

    let policy_spec = resolve_n8n_policy(&policy_value)?;
    let policy = load_cli_policy(Path::new("."), Some(&policy_spec)).map_err(|(_, msg)| msg)?;
    let effective_opf = resolve_effective_opf(Path::new("."), Some(&policy_spec), opf_args)?;

    let normalized = normalize_newlines(text);
    let (result, sanitized) = scan_text_with_opf(
        &normalized,
        &policy,
        &default_scan_options(),
        &effective_opf,
    )?;

    let source = obj
        .get("source")
        .and_then(Value::as_str)
        .unwrap_or("<stdin>");
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("n8n-content");

    let mut payload = match result_to_payload(&result) {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    payload.insert("advisory".to_string(), json!(result.blocked));
    payload.insert("policy".to_string(), json!(policy_spec));
    payload.insert("source".to_string(), json!(source));
    payload.insert("name".to_string(), json!(name));
    payload.insert("sanitized_text".to_string(), json!(sanitized));
    Ok(Value::Object(payload))
}

fn resolve_n8n_policy(value: &str) -> Result<String, String> {
    let p = expand_user(Path::new(value));
    if p.is_file() {
        return Ok(p.to_string_lossy().into_owned());
    }
    for (alias, canonical) in N8N_POLICY_ALIASES {
        if *alias == value {
            return Ok((*canonical).to_string());
        }
    }
    Err(format!("unknown policy alias or file: {value}"))
}

pub fn run_n8n_advisory(
    policy_arg: Option<&str>,
    strict: bool,
    opf_args: &OpfArgs,
) -> CommandOutcome {
    let mut raw = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut raw) {
        return CommandOutcome::err(2, format!("error: cannot read stdin: {err}"));
    }
    let input = if raw.trim().is_empty() { "{}" } else { &raw };
    let request: Value = match serde_json::from_str(input) {
        Ok(v) => v,
        Err(err) => {
            return CommandOutcome {
                exit_code: 2,
                stdout: Some(json_pretty(&json!({
                    "blocked": true,
                    "error": err.to_string(),
                    "ok": false,
                }))),
                stderr: None,
            };
        }
    };

    match run_advisory_check(&request, policy_arg, opf_args) {
        Ok(payload) => {
            let blocked = payload
                .get("blocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            CommandOutcome {
                exit_code: if strict && blocked { 1 } else { 0 },
                stdout: Some(json_pretty(&payload)),
                stderr: None,
            }
        }
        Err(err) => CommandOutcome {
            exit_code: 2,
            stdout: Some(json_pretty(&json!({
                "blocked": true,
                "error": err,
                "ok": false,
            }))),
            stderr: None,
        },
    }
}

fn default_n8n_fixtures_dir() -> PathBuf {
    let local = PathBuf::from("src/brigade/guard/examples/n8n-validation");
    if local.is_dir() {
        return local;
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../src/brigade/guard/examples/n8n-validation")
}

pub fn run_n8n_validate(
    fixtures_dir_arg: Option<&str>,
    policy_arg: Option<&str>,
    as_json: bool,
    opf_args: &OpfArgs,
) -> CommandOutcome {
    let fixtures_dir = match fixtures_dir_arg {
        Some(raw) => expand_user(Path::new(raw)),
        None => default_n8n_fixtures_dir(),
    };

    let payload = if !fixtures_dir.is_dir() {
        json!({
            "error": "fixtures directory does not exist",
            "fixtures": [],
            "fixtures_dir": fixtures_dir.to_string_lossy(),
            "ok": false,
        })
    } else {
        let mut fixture_paths: Vec<PathBuf> = std::fs::read_dir(&fixtures_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
            .collect();
        fixture_paths.sort();

        if fixture_paths.is_empty() {
            json!({
                "error": "no JSON fixtures found",
                "fixtures": [],
                "fixtures_dir": fixtures_dir.to_string_lossy(),
                "ok": false,
            })
        } else {
            let results: Vec<Value> = fixture_paths
                .iter()
                .map(|p| run_fixture(p, policy_arg, opf_args))
                .collect();
            let all_ok = results
                .iter()
                .all(|item| item.get("ok").and_then(Value::as_bool).unwrap_or(false));
            json!({
                "fixtures": results,
                "fixtures_dir": fixtures_dir.to_string_lossy(),
                "ok": all_ok,
            })
        }
    };

    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let rendered = if as_json {
        json_pretty(&payload)
    } else {
        format_n8n_validation_text(&payload)
    };
    CommandOutcome {
        exit_code: if ok { 0 } else { 1 },
        stdout: Some(rendered),
        stderr: None,
    }
}

fn run_fixture(path: &Path, default_policy_arg: Option<&str>, opf_args: &OpfArgs) -> Value {
    let inner = || -> Result<Value, String> {
        let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let fixture: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let Some(obj) = fixture.as_object() else {
            return Err("fixture must be a JSON object".to_string());
        };
        let Some(req_obj) = obj.get("request").and_then(Value::as_object) else {
            return Err("fixture must include object field 'request'".to_string());
        };
        let Some(expected) = obj.get("expected").and_then(Value::as_object) else {
            return Err("fixture must include object field 'expected'".to_string());
        };

        let public_req: Map<String, Value> = req_obj
            .iter()
            .filter(|(k, _)| !k.starts_with('_'))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let result = run_advisory_check(&Value::Object(public_req), default_policy_arg, opf_args)?;

        let mut failures = Vec::new();
        for key in ["blocked", "changed"] {
            if let Some(exp_val) = expected.get(key) {
                let got_val = result.get(key);
                if got_val != Some(exp_val) {
                    failures.push(format!(
                        "expected {key}={exp_val}, got {}",
                        got_val
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "null".into())
                    ));
                }
            }
        }
        let actual_rule_ids: Vec<String> = result
            .get("findings")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|f| f.get("rule_id").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(exp_rules) = expected.get("finding_rule_ids").and_then(Value::as_array) {
            let exp_ids: Vec<String> = exp_rules
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            if actual_rule_ids != exp_ids {
                failures.push(format!(
                    "expected finding_rule_ids={exp_ids:?}, got {actual_rule_ids:?}"
                ));
            }
        }

        Ok(json!({
            "blocked": result.get("blocked").and_then(Value::as_bool).unwrap_or(false),
            "changed": result.get("changed").and_then(Value::as_bool).unwrap_or(false),
            "failures": failures,
            "finding_rule_ids": actual_rule_ids,
            "name": result.get("name").and_then(Value::as_str).unwrap_or("n8n-content"),
            "ok": failures.is_empty(),
            "path": path.to_string_lossy(),
        }))
    };

    match inner() {
        Ok(v) => v,
        Err(err) => json!({
            "failures": [err],
            "ok": false,
            "path": path.to_string_lossy(),
        }),
    }
}

fn format_n8n_validation_text(payload: &Value) -> String {
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let mut lines = vec![format!(
        "Content Guard n8n validation: {}",
        if ok { "pass" } else { "fail" }
    )];
    if let Some(err) = payload.get("error").and_then(Value::as_str) {
        lines.push(err.to_string());
    }
    if let Some(fixtures) = payload.get("fixtures").and_then(Value::as_array) {
        for fixture in fixtures {
            let f_ok = fixture.get("ok").and_then(Value::as_bool).unwrap_or(false);
            let path = fixture.get("path").and_then(Value::as_str).unwrap_or("");
            lines.push(format!("{} {path}", if f_ok { "PASS" } else { "FAIL" }));
            if let Some(blocked) = fixture.get("blocked").and_then(Value::as_bool) {
                let name = fixture.get("name").and_then(Value::as_str).unwrap_or("");
                let changed = fixture
                    .get("changed")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let rules: Vec<&str> = fixture
                    .get("finding_rule_ids")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let rules_str = if rules.is_empty() {
                    "-".to_string()
                } else {
                    rules.join(",")
                };
                lines.push(format!(
                    "  name={name} blocked={blocked} changed={changed} rules={rules_str}"
                ));
            }
            if let Some(failures) = fixture.get("failures").and_then(Value::as_array) {
                for failure in failures {
                    if let Some(s) = failure.as_str() {
                        lines.push(format!("  {s}"));
                    }
                }
            }
        }
    }
    lines.join("\n")
}
