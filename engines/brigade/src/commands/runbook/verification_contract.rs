//! Runbook verification_contract validation, plan views, command resolution,
//! and receipt payload builders matching Python `brigade.verification_contract`.

use serde_json::{Map, Value as JsonValue, json};

pub const VERIFICATION_CONTRACT_SCHEMA: &str = "brigade.verification_contract.v1";
pub const VERIFICATION_CONTRACT_SCHEMA_VERSION: u64 = 1;

const ROLLBACK_POLICIES: &[&str] = &["none", "manual", "command", "git-restore"];
const VERIFIER_SOURCES: &[&str] = &["command", "argv", "manifest_id", "manifest_checks"];

#[derive(Debug, Clone)]
pub enum CommandSpec {
    Shell(String),
    Argv(Vec<String>),
}

impl CommandSpec {
    pub fn display_value(&self) -> JsonValue {
        match self {
            Self::Shell(cmd) => json!(cmd),
            Self::Argv(argv) => json!(argv),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerificationBudget {
    pub latency_seconds: f64,
    pub token_budget: Option<u64>,
    pub wall_clock_seconds: Option<u64>,
    pub worker_dispatch_count: Option<u64>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

impl VerificationBudget {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = Map::new();
        obj.insert("latency_seconds".into(), number_json(self.latency_seconds));
        if let Some(token_budget) = self.token_budget {
            obj.insert("token_budget".into(), json!(token_budget));
        }
        if let Some(wall_clock_seconds) = self.wall_clock_seconds {
            obj.insert("wall_clock_seconds".into(), json!(wall_clock_seconds));
        }
        if let Some(worker_dispatch_count) = self.worker_dispatch_count {
            obj.insert("worker_dispatch_count".into(), json!(worker_dispatch_count));
        }
        if let Some(input_tokens) = self.input_tokens {
            obj.insert("input_tokens".into(), json!(input_tokens));
        }
        if let Some(output_tokens) = self.output_tokens {
            obj.insert("output_tokens".into(), json!(output_tokens));
        }
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationRollback {
    pub policy: String,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub timeout_seconds: Option<f64>,
    pub cwd: Option<String>,
    pub notes: Option<String>,
}

impl VerificationRollback {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = Map::new();
        obj.insert("policy".into(), json!(self.policy));
        if let Some(ref cmd) = self.command {
            obj.insert("command".into(), json!(cmd));
        }
        if let Some(ref argv) = self.argv {
            obj.insert("argv".into(), json!(argv));
        }
        if let Some(t) = self.timeout_seconds {
            obj.insert("timeout_seconds".into(), number_json(t));
        }
        if let Some(ref cwd) = self.cwd {
            obj.insert("cwd".into(), json!(cwd));
        }
        if let Some(ref notes) = self.notes {
            obj.insert("notes".into(), json!(notes));
        }
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationVerifier {
    pub source: String,
    pub command: Option<String>,
    pub argv: Option<Vec<String>>,
    pub manifest_id: Option<String>,
    pub manifest_checks: Option<Vec<String>>,
    pub timeout_seconds: Option<f64>,
    pub cwd: Option<String>,
}

impl VerificationVerifier {
    pub fn to_json(&self) -> JsonValue {
        let mut obj = Map::new();
        obj.insert("source".into(), json!(self.source));
        if let Some(ref cmd) = self.command {
            obj.insert("command".into(), json!(cmd));
        }
        if let Some(ref argv) = self.argv {
            obj.insert("argv".into(), json!(argv));
        }
        if let Some(ref mid) = self.manifest_id {
            obj.insert("manifest_id".into(), json!(mid));
        }
        if let Some(ref checks) = self.manifest_checks {
            obj.insert("manifest_checks".into(), json!(checks));
        }
        if let Some(t) = self.timeout_seconds {
            obj.insert("timeout_seconds".into(), number_json(t));
        }
        if let Some(ref cwd) = self.cwd {
            obj.insert("cwd".into(), json!(cwd));
        }
        JsonValue::Object(obj)
    }
}

#[derive(Debug, Clone)]
pub struct VerificationContract {
    pub schema: String,
    pub schema_version: u64,
    pub verifier: VerificationVerifier,
    pub rollback: VerificationRollback,
    pub budget: VerificationBudget,
}

impl VerificationContract {
    pub fn to_json(&self) -> JsonValue {
        json!({
            "schema": self.schema,
            "schema_version": self.schema_version,
            "verifier": self.verifier.to_json(),
            "rollback": self.rollback.to_json(),
            "budget": self.budget.to_json(),
        })
    }
}

fn number_json(value: f64) -> JsonValue {
    if value.fract() == 0.0 && value >= 0.0 && value <= (u64::MAX as f64) {
        json!(value as u64)
    } else {
        json!(value)
    }
}

fn non_empty_str(val: Option<&JsonValue>) -> Option<String> {
    val.and_then(JsonValue::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn non_empty_str_list(val: Option<&JsonValue>) -> Option<Vec<String>> {
    let arr = val?.as_array()?;
    if arr.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str()?;
        if s.trim().is_empty() {
            return None;
        }
        out.push(s.to_string());
    }
    Some(out)
}

fn positive_f64(val: Option<&JsonValue>) -> Option<f64> {
    let v = val?;
    if v.is_boolean() {
        return None;
    }
    let n = v.as_f64()?;
    if n.is_finite() && n > 0.0 {
        Some(n)
    } else {
        None
    }
}

fn non_negative_u64(val: Option<&JsonValue>) -> Option<u64> {
    let v = val?;
    if v.is_boolean() {
        return None;
    }
    v.as_u64()
}

fn positive_u64(val: Option<&JsonValue>) -> Option<u64> {
    let v = val?;
    if v.is_boolean() {
        return None;
    }
    let n = v.as_u64()?;
    if n > 0 { Some(n) } else { None }
}

pub fn extract_contract_payload(
    container: &Map<String, JsonValue>,
) -> Option<&Map<String, JsonValue>> {
    container
        .get("verification_contract")
        .and_then(JsonValue::as_object)
}

fn inferred_verifier_source(verifier: &Map<String, JsonValue>) -> Option<String> {
    if let Some(src) = verifier.get("source") {
        if !src.is_null() {
            return non_empty_str(Some(src));
        }
    }
    if verifier.get("command").is_some_and(|v| !v.is_null()) {
        return Some("command".to_string());
    }
    if verifier.get("argv").is_some_and(|v| !v.is_null()) {
        return Some("argv".to_string());
    }
    if verifier.get("manifest_id").is_some_and(|v| !v.is_null()) {
        return Some("manifest_id".to_string());
    }
    if verifier
        .get("manifest_checks")
        .is_some_and(|v| !v.is_null())
    {
        return Some("manifest_checks".to_string());
    }
    None
}

pub fn validate_contract_payload(
    payload: &Map<String, JsonValue>,
    allow_manifest_checks: bool,
) -> Vec<String> {
    let mut errors = Vec::new();

    if let Some(schema_val) = payload.get("schema") {
        if !schema_val.is_null() && schema_val.as_str() != Some(VERIFICATION_CONTRACT_SCHEMA) {
            errors.push(format!(
                "verification_contract.schema must be '{VERIFICATION_CONTRACT_SCHEMA}'"
            ));
        }
    }
    if let Some(sv) = payload.get("schema_version") {
        if !sv.is_null()
            && (sv.is_boolean() || sv.as_u64() != Some(VERIFICATION_CONTRACT_SCHEMA_VERSION))
        {
            errors.push(format!(
                "verification_contract.schema_version must be {VERIFICATION_CONTRACT_SCHEMA_VERSION}"
            ));
        }
    }

    match payload.get("verifier").and_then(JsonValue::as_object) {
        None => errors.push("verification_contract.verifier must be a JSON object".into()),
        Some(verifier) => {
            let source = inferred_verifier_source(verifier);
            match source.as_deref() {
                None => errors.push("verification_contract.verifier.source is required".into()),
                Some(src) if !VERIFIER_SOURCES.contains(&src) => errors.push(format!(
                    "verification_contract.verifier.source must be one of: {}",
                    VERIFIER_SOURCES.join(", ")
                )),
                Some("manifest_checks") if !allow_manifest_checks => errors.push(
                    "verification_contract.verifier.source 'manifest_checks' is not allowed here"
                        .into(),
                ),
                Some("command") => {
                    let has_str = non_empty_str(verifier.get("command")).is_some();
                    let has_list = non_empty_str_list(verifier.get("command")).is_some();
                    if !has_str && !has_list {
                        errors.push(
                            "verification_contract.verifier.command must be a non-empty string or list of strings"
                                .into(),
                        );
                    }
                }
                Some("argv") => {
                    if non_empty_str_list(verifier.get("argv")).is_none() {
                        errors.push(
                            "verification_contract.verifier.argv must be a non-empty list of strings"
                                .into(),
                        );
                    }
                }
                Some("manifest_id") => {
                    if non_empty_str(verifier.get("manifest_id")).is_none() {
                        errors.push(
                            "verification_contract.verifier.manifest_id must be a non-empty string"
                                .into(),
                        );
                    }
                }
                Some("manifest_checks") => {
                    if non_empty_str_list(verifier.get("manifest_checks")).is_none() {
                        errors.push(
                            "verification_contract.verifier.manifest_checks must be a non-empty list of strings"
                                .into(),
                        );
                    }
                }
                Some(_) => {}
            }
            if let Some(t) = verifier.get("timeout_seconds") {
                if !t.is_null() && positive_f64(Some(t)).is_none() {
                    errors.push(
                        "verification_contract.verifier.timeout_seconds must be a positive number"
                            .into(),
                    );
                }
            }
            if let Some(cwd) = verifier.get("cwd") {
                if !cwd.is_null() && non_empty_str(Some(cwd)).is_none() {
                    errors.push(
                        "verification_contract.verifier.cwd must be a non-empty string".into(),
                    );
                }
            }
        }
    }

    match payload.get("rollback").and_then(JsonValue::as_object) {
        None => errors.push("verification_contract.rollback must be a JSON object".into()),
        Some(rollback) => {
            let policy = non_empty_str(rollback.get("policy"));
            match policy.as_deref() {
                None => errors.push("verification_contract.rollback.policy is required".into()),
                Some(p) if !ROLLBACK_POLICIES.contains(&p) => errors.push(format!(
                    "verification_contract.rollback.policy must be one of: {}",
                    ROLLBACK_POLICIES.join(", ")
                )),
                Some("command") => {
                    let has_cmd = non_empty_str(rollback.get("command")).is_some()
                        || non_empty_str_list(rollback.get("command")).is_some();
                    let has_argv = non_empty_str_list(rollback.get("argv")).is_some();
                    if !has_cmd && !has_argv {
                        errors.push(
                            "verification_contract.rollback with policy 'command' requires command or argv"
                                .into(),
                        );
                    }
                }
                Some(_) => {}
            }
            if let Some(t) = rollback.get("timeout_seconds") {
                if !t.is_null() && positive_f64(Some(t)).is_none() {
                    errors.push(
                        "verification_contract.rollback.timeout_seconds must be a positive number"
                            .into(),
                    );
                }
            }
            if let Some(cwd) = rollback.get("cwd") {
                if !cwd.is_null() && non_empty_str(Some(cwd)).is_none() {
                    errors.push(
                        "verification_contract.rollback.cwd must be a non-empty string".into(),
                    );
                }
            }
            if let Some(notes) = rollback.get("notes") {
                if !notes.is_null() && !notes.is_string() {
                    errors.push("verification_contract.rollback.notes must be a string".into());
                }
            }
        }
    }

    match payload.get("budget").and_then(JsonValue::as_object) {
        None => errors.push("verification_contract.budget must be a JSON object".into()),
        Some(budget) => {
            if positive_u64(budget.get("latency_seconds")).is_none() {
                errors.push(
                    "verification_contract.budget.latency_seconds must be a positive integer"
                        .into(),
                );
            }
            if let Some(tb) = budget.get("token_budget") {
                if !tb.is_null() && non_negative_u64(Some(tb)).is_none() {
                    errors.push(
                        "verification_contract.budget.token_budget must be a non-negative integer"
                            .into(),
                    );
                }
            }
            for field in [
                "wall_clock_seconds",
                "worker_dispatch_count",
                "input_tokens",
                "output_tokens",
            ] {
                if let Some(val) = budget.get(field) {
                    if positive_u64(Some(val)).is_none() {
                        errors.push(format!(
                            "verification_contract.budget.{field} must be a positive integer"
                        ));
                    }
                }
            }
        }
    }

    errors
}

pub fn contract_from_payload(
    payload: &Map<String, JsonValue>,
    allow_manifest_checks: bool,
) -> Result<VerificationContract, String> {
    let errors = validate_contract_payload(payload, allow_manifest_checks);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let verifier_obj = payload["verifier"].as_object().unwrap();
    let rollback_obj = payload["rollback"].as_object().unwrap();
    let budget_obj = payload["budget"].as_object().unwrap();

    let raw_source = inferred_verifier_source(verifier_obj).unwrap();
    let (verifier_source, verifier_command, verifier_argv) = if raw_source == "command" {
        if let Some(cmd_list) = non_empty_str_list(verifier_obj.get("command")) {
            ("argv".to_string(), None, Some(cmd_list))
        } else {
            (
                raw_source,
                non_empty_str(verifier_obj.get("command")),
                non_empty_str_list(verifier_obj.get("argv")),
            )
        }
    } else {
        (
            raw_source,
            non_empty_str(verifier_obj.get("command")),
            non_empty_str_list(verifier_obj.get("argv")),
        )
    };
    let verifier = VerificationVerifier {
        source: verifier_source,
        command: verifier_command,
        argv: verifier_argv,
        manifest_id: non_empty_str(verifier_obj.get("manifest_id")),
        manifest_checks: non_empty_str_list(verifier_obj.get("manifest_checks")),
        timeout_seconds: positive_f64(verifier_obj.get("timeout_seconds")),
        cwd: non_empty_str(verifier_obj.get("cwd")),
    };
    let explicit_rb_argv = non_empty_str_list(rollback_obj.get("argv"));
    let (rollback_command, rollback_argv) = if explicit_rb_argv.is_some() {
        (non_empty_str(rollback_obj.get("command")), explicit_rb_argv)
    } else if let Some(cmd_list) = non_empty_str_list(rollback_obj.get("command")) {
        (None, Some(cmd_list))
    } else {
        (non_empty_str(rollback_obj.get("command")), None)
    };
    let rollback = VerificationRollback {
        policy: non_empty_str(rollback_obj.get("policy")).unwrap(),
        command: rollback_command,
        argv: rollback_argv,
        timeout_seconds: positive_f64(rollback_obj.get("timeout_seconds")),
        cwd: non_empty_str(rollback_obj.get("cwd")),
        notes: rollback_obj
            .get("notes")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
    };
    let budget = VerificationBudget {
        latency_seconds: positive_u64(budget_obj.get("latency_seconds")).unwrap() as f64,
        token_budget: non_negative_u64(budget_obj.get("token_budget")),
        wall_clock_seconds: positive_u64(budget_obj.get("wall_clock_seconds")),
        worker_dispatch_count: positive_u64(budget_obj.get("worker_dispatch_count")),
        input_tokens: positive_u64(budget_obj.get("input_tokens")),
        output_tokens: positive_u64(budget_obj.get("output_tokens")),
    };
    Ok(VerificationContract {
        schema: VERIFICATION_CONTRACT_SCHEMA.to_string(),
        schema_version: VERIFICATION_CONTRACT_SCHEMA_VERSION,
        verifier,
        rollback,
        budget,
    })
}

pub fn contract_plan_view(
    payload: Option<&Map<String, JsonValue>>,
    consequential: bool,
    allow_manifest_checks: bool,
) -> JsonValue {
    let Some(map) = payload else {
        if consequential {
            return json!({
                "present": false,
                "complete": false,
                "consequential": true,
                "incompleteness_reasons": ["missing verification_contract"],
                "blockers": ["consequential runbook is missing verification_contract"],
            });
        }
        return json!({
            "present": false,
            "complete": false,
            "consequential": false,
            "incompleteness_reasons": [],
            "blockers": [],
        });
    };

    let errors = validate_contract_payload(map, allow_manifest_checks);
    if errors.is_empty() {
        let contract = contract_from_payload(map, allow_manifest_checks).unwrap();
        return json!({
            "present": true,
            "complete": true,
            "consequential": consequential,
            "incompleteness_reasons": [],
            "blockers": [],
            "contract": contract.to_json(),
        });
    }

    let mut reasons = Vec::new();
    if !map.get("verifier").is_some_and(JsonValue::is_object) {
        reasons.push("missing verifier".to_string());
    }
    if !map.get("rollback").is_some_and(JsonValue::is_object) {
        reasons.push("missing rollback".to_string());
    }
    if !map.get("budget").is_some_and(JsonValue::is_object) {
        reasons.push("missing budget".to_string());
    }
    if reasons.is_empty() {
        reasons = errors.clone();
    }

    let blockers = if consequential {
        errors.clone()
    } else {
        Vec::new()
    };

    json!({
        "present": true,
        "complete": false,
        "consequential": consequential,
        "incompleteness_reasons": reasons,
        "blockers": blockers,
        "declared": JsonValue::Object(map.clone()),
        "errors": errors,
    })
}

pub fn resolve_verifier_command(contract: &VerificationContract) -> Result<CommandSpec, String> {
    match contract.verifier.source.as_str() {
        "command" => contract
            .verifier
            .command
            .clone()
            .map(CommandSpec::Shell)
            .ok_or_else(|| "verifier command is missing".to_string()),
        "argv" => contract
            .verifier
            .argv
            .clone()
            .map(CommandSpec::Argv)
            .ok_or_else(|| "verifier argv is missing".to_string()),
        "manifest_id" => Err(
            "runbook verification_contract verifier.source 'manifest_id' is not supported for direct runbook execution"
                .into(),
        ),
        "manifest_checks" => Err(
            "runbook verification_contract verifier.source 'manifest_checks' is not supported for direct runbook execution"
                .into(),
        ),
        other => Err(format!("unsupported verifier.source '{other}'")),
    }
}

pub fn resolve_rollback_command(
    contract: &VerificationContract,
) -> Result<Option<CommandSpec>, String> {
    match contract.rollback.policy.as_str() {
        "none" | "manual" => Ok(None),
        "git-restore" => Ok(Some(CommandSpec::Argv(vec![
            "git".into(),
            "restore".into(),
            "--worktree".into(),
            "--".into(),
            ".".into(),
        ]))),
        "command" => {
            if let Some(ref argv) = contract.rollback.argv {
                Ok(Some(CommandSpec::Argv(argv.clone())))
            } else if let Some(ref cmd) = contract.rollback.command {
                Ok(Some(CommandSpec::Shell(cmd.clone())))
            } else {
                Err("rollback policy 'command' requires command or argv".into())
            }
        }
        other => Err(format!("unsupported rollback.policy '{other}'")),
    }
}

pub fn budget_use_payload(
    contract: &VerificationContract,
    latency_seconds_used: f64,
    tokens_used: Option<u64>,
) -> JsonValue {
    let rounded = (latency_seconds_used * 10000.0).round() / 10000.0;
    let mut exhausted = latency_seconds_used > contract.budget.latency_seconds;
    if let (Some(used), Some(limit)) = (tokens_used, contract.budget.token_budget) {
        if used > limit {
            exhausted = true;
        }
    }
    let mut obj = Map::new();
    obj.insert(
        "latency_seconds_budget".into(),
        number_json(contract.budget.latency_seconds),
    );
    obj.insert("latency_seconds_used".into(), json!(rounded));
    obj.insert(
        "token_budget".into(),
        contract
            .budget
            .token_budget
            .map(|n| json!(n))
            .unwrap_or(JsonValue::Null),
    );
    obj.insert(
        "tokens_used".into(),
        tokens_used.map(|n| json!(n)).unwrap_or(JsonValue::Null),
    );
    obj.insert("exhausted".into(), json!(exhausted));
    if let Some(input_tokens) = contract.budget.input_tokens {
        obj.insert("input_tokens_budget".into(), json!(input_tokens));
    }
    if let Some(output_tokens) = contract.budget.output_tokens {
        obj.insert("output_tokens_budget".into(), json!(output_tokens));
    }
    JsonValue::Object(obj)
}

pub fn verification_outcome_payload(
    status: &str,
    exit_code: Option<i32>,
    detail: Option<&str>,
    command: Option<JsonValue>,
) -> JsonValue {
    let mut obj = Map::new();
    obj.insert("status".into(), json!(status));
    obj.insert("independent_of_model_completion".into(), json!(true));
    if let Some(rc) = exit_code {
        obj.insert("exit_code".into(), json!(rc));
    }
    if let Some(d) = detail {
        obj.insert("detail".into(), json!(d));
    }
    if let Some(cmd) = command {
        obj.insert("command".into(), cmd);
    }
    JsonValue::Object(obj)
}

pub fn model_completion_payload(status: &str, detail: Option<&str>) -> JsonValue {
    let mut obj = Map::new();
    obj.insert("status".into(), json!(status));
    if let Some(d) = detail {
        obj.insert("detail".into(), json!(d));
    }
    JsonValue::Object(obj)
}

pub fn rollback_outcome_payload(
    status: &str,
    policy: &str,
    exit_code: Option<i32>,
    detail: Option<&str>,
    command: Option<JsonValue>,
) -> JsonValue {
    let mut obj = Map::new();
    obj.insert("status".into(), json!(status));
    obj.insert("policy".into(), json!(policy));
    if let Some(rc) = exit_code {
        obj.insert("exit_code".into(), json!(rc));
    }
    if let Some(d) = detail {
        obj.insert("detail".into(), json!(d));
    }
    if let Some(cmd) = command {
        obj.insert("command".into(), cmd);
    }
    JsonValue::Object(obj)
}
