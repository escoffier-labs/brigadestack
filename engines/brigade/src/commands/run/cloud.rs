//! Native Rust implementations of `brigade run cloud sync|launch|doctor|canary|grokbot`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use brigade_fleet_client::{
    CLOUD_ADMIT_TTL_SECONDS, CLOUD_BOUND_TTL_SECONDS, CloudAdmitRequest, Env, FleetClient,
};
use brigade_verify_engine::sha256_hex;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty};

fn checked_target_dir(raw: &Path) -> Result<std::path::PathBuf, String> {
    let expanded = expand_user(raw);
    let resolved = std::fs::canonicalize(&expanded).unwrap_or(expanded);
    if !resolved.is_dir() {
        return Err(format!(
            "--target is not a directory: {}",
            resolved.display()
        ));
    }
    Ok(resolved)
}

use super::{
    CloudDiagnosticProvider, CloudLaunchArgs, CloudProvider, CloudProviderProbeArgs,
    CloudSimpleArgs, build_status_payload, load_registry, preflight_registry,
    register_launched_entry,
};

const SYNC_SCHEMA: &str = "brigade.run.cloud.sync.v1";
const LAUNCH_LABEL_MAX: usize = 120;
const PROMPT_FILE_MAX_BYTES: usize = 256 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(12);

const CLAUDE_RUNBOOK: &str = "docs/claude-cloud-capabilities.md#conductor-runbook";
const CLAUDE_SOURCE_DETAIL: &str = "conductor-launched routine sessions are tracked from the local registry; status comes from GitHub and conductor-reported run state; launch stays with the conductor";
const CLAUDE_LAUNCH_REFUSAL_DETAIL: &str = "Brigade does not launch Claude cloud sessions. The conductor launches them through one-time Claude Code routines, then records the session with `brigade run cloud register --provider claude-cloud`. Runbook: docs/claude-cloud-capabilities.md#conductor-runbook";

const REMOVED_IN: &str = "0.32.0";
const REMOVED_REPLACEMENT: &str =
    "Use brigade hub connector setup --id cloud-agent with independent credentials.";

fn diagnostic_provider_str(p: CloudDiagnosticProvider) -> &'static str {
    match p {
        CloudDiagnosticProvider::CursorCloud => "cursor-cloud",
        CloudDiagnosticProvider::GrokbotCloud => "grokbot-cloud",
        CloudDiagnosticProvider::ClaudeCloud => "claude-cloud",
        CloudDiagnosticProvider::DevinCloud => "devin-cloud",
    }
}

fn is_active_state(state: Option<&str>) -> bool {
    matches!(
        state.map(str::to_ascii_lowercase).as_deref(),
        Some("queued" | "pending" | "running" | "in_progress" | "active" | "working" | "claimed")
    )
}

fn cursor_api_key() -> Option<String> {
    for var in ["CURSOR_API_KEY", "CURSOR_CLOUD_API_KEY"] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn devin_config() -> Result<Option<(String, String, String)>, &'static str> {
    let key = std::env::var("DEVIN_API_KEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let org = std::env::var("DEVIN_ORG_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match (key, org) {
        (None, _) => Ok(None),
        (Some(_), None) => Err("missing-org-id"),
        (Some(k), Some(o)) => {
            if !o
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Err("bad-org-id");
            }
            let base = std::env::var("DEVIN_API_BASE")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "https://api.devin.ai".to_string());
            Ok(Some((k, o, base)))
        }
    }
}

fn normalize_repo_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(".git");
    let slug = trimmed
        .strip_prefix("https://github.com/")
        .or_else(|| trimmed.strip_prefix("git@github.com:"))
        .unwrap_or(trimmed);
    let mut parts = slug.split('/');
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() || owner.is_empty() || repo.is_empty() {
        return None;
    }
    let valid_part = |p: &str| {
        p.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    };
    if !valid_part(owner) || !valid_part(repo) {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

fn canonicalize_launch_label(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > LAUNCH_LABEL_MAX {
        return Err("bad-label");
    }
    if trimmed.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
        return Err("bad-label");
    }
    Ok(trimmed.to_string())
}

fn validate_devin_options(
    title: Option<&str>,
    tags: &[String],
    max_acu_limit: Option<i64>,
) -> Result<(), &'static str> {
    if let Some(t) = title {
        if t.trim().is_empty()
            || t.chars().count() > 200
            || t.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
        {
            return Err("bad-title");
        }
    }
    if tags.len() > 20 {
        return Err("bad-tag");
    }
    for tag in tags {
        if tag.trim().is_empty()
            || tag.len() > 64
            || !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
        {
            return Err("bad-tag");
        }
    }
    if let Some(limit) = max_acu_limit {
        if !(1..=1000).contains(&limit) {
            return Err("bad-max-acu-limit");
        }
    }
    Ok(())
}

fn read_prompt_file_safe(raw_path: &Path) -> Result<String, &'static str> {
    let path = expand_user(raw_path);
    let meta = std::fs::symlink_metadata(&path).map_err(|_| "bad-prompt-file")?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("bad-prompt-file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o022) != 0 {
            return Err("bad-prompt-file");
        }
    }
    let len = meta.len() as usize;
    if len == 0 || len > PROMPT_FILE_MAX_BYTES {
        return Err("bad-prompt-file");
    }
    let data = std::fs::read(&path).map_err(|_| "bad-prompt-file")?;
    if data.is_empty() || data.len() > PROMPT_FILE_MAX_BYTES {
        return Err("bad-prompt-file");
    }
    let text = String::from_utf8(data).map_err(|_| "bad-prompt-file")?;
    if text.trim().is_empty() {
        return Err("bad-prompt-file");
    }
    Ok(text)
}

/// Bounded HTTP request via `curl -K -` so auth headers are sent on stdin and never appear on argv.
fn curl_json_request(
    method: &str,
    url: &str,
    bearer_token: Option<&str>,
    basic_user: Option<&str>,
    json_body: Option<&Value>,
) -> Result<(u16, String), &'static str> {
    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{url}\"\n"));
    cfg.push_str(&format!("request = \"{method}\"\n"));
    cfg.push_str("silent\nshow-error\n");
    cfg.push_str("connect-timeout = 5\nmax-time = 10\n");
    cfg.push_str("header = \"Accept: application/json\"\n");
    if let Some(tok) = bearer_token {
        cfg.push_str(&format!("header = \"Authorization: Bearer {tok}\"\n"));
    }
    if let Some(user) = basic_user {
        cfg.push_str(&format!("user = \"{user}:\"\n"));
    }
    if let Some(body) = json_body {
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        let serialized = serde_json::to_string(body).map_err(|_| "transport-failure")?;
        let escaped = serialized.replace('\\', "\\\\").replace('"', "\\\"");
        cfg.push_str(&format!("data-raw = \"{escaped}\"\n"));
    }
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");

    let mut child = Command::new("curl")
        .args(["-K", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "curl-unavailable")?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg.as_bytes());
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child.wait_with_output().map_err(|_| "transport-failure")?;
                if !output.status.success() {
                    return Err("transport-failure");
                }
                let text = String::from_utf8_lossy(&output.stdout).to_string();
                let (body, code_str) = text.rsplit_once('\n').ok_or("transport-failure")?;
                let code: u16 = code_str.trim().parse().map_err(|_| "transport-failure")?;
                return Ok((code, body.to_string()));
            }
            Ok(None) => {
                if start.elapsed() >= HTTP_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("transport-failure");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => return Err("transport-failure"),
        }
    }
}

fn format_sources_text(sources: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(obj) = sources.as_object() {
        for (name, src) in obj {
            let wired = if src.get("wired").and_then(Value::as_bool).unwrap_or(false) {
                "wired"
            } else {
                "unwired"
            };
            let authority = src.get("authority").and_then(Value::as_str).unwrap_or("");
            let detail = src
                .get("detail")
                .and_then(Value::as_str)
                .or_else(|| src.get("reason").and_then(Value::as_str))
                .unwrap_or("");
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(" {detail}")
            };
            lines.push(format!("source {name}: {wired} ({authority}){suffix}"));
        }
    }
    lines
}

fn is_terminal_state(state: Option<&str>) -> bool {
    matches!(
        state.map(str::to_ascii_lowercase).as_deref(),
        Some(
            "completed"
                | "succeeded"
                | "ready"
                | "applied"
                | "finished"
                | "failed"
                | "errored"
                | "error"
                | "cancelled"
                | "canceled"
                | "expired"
                | "stopped"
                | "terminated"
                | "interrupted"
                | "timed_out"
                | "timeout"
        )
    )
}

fn classification_for_provider_state(state: &str) -> &'static str {
    match state.to_ascii_lowercase().as_str() {
        "ready" | "completed" | "succeeded" | "applied" | "finished" => "ready-to-land",
        "landed" | "merged" => "landed",
        "failed" | "errored" | "error" | "cancelled" | "canceled" | "expired" | "interrupted"
        | "timed_out" | "timeout" | "stopped" | "terminated" => "needs-investigation",
        _ => "pending",
    }
}

fn build_fleet_runtime() -> Result<(tokio::runtime::Runtime, FleetClient), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;
    let client = rt
        .block_on(async { FleetClient::from_env(&Env::from_process()) })
        .map_err(|e| format!("failed to load fleet config: {e}"))?;
    Ok((rt, client))
}

fn lease_label(provider: &str, repo: &str, prompt_hash: &str) -> String {
    let short_hash = &prompt_hash[..prompt_hash.len().min(12)];
    let slug = normalize_repo_slug(repo).unwrap_or_else(|| "repo".to_string());
    let raw = format!("{provider}:{slug}:{short_hash}");
    raw.chars().take(LAUNCH_LABEL_MAX).collect()
}

fn observe_providers() -> (BTreeMap<String, String>, Map<String, Value>) {
    let mut observed = BTreeMap::new();
    let mut sources = Map::new();

    if let Some(key) = cursor_api_key() {
        let base = std::env::var("CURSOR_API_BASE")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "https://api.cursor.com".to_string());
        let url = format!("{base}/v1/agents");
        match curl_json_request("GET", &url, None, Some(&key), None) {
            Ok((code, body)) if (200..300).contains(&code) => {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let items = parsed
                    .get("items")
                    .or_else(|| parsed.get("agents"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for item in &items {
                    if let (Some(id), Some(st)) = (
                        item.get("id").and_then(Value::as_str),
                        item.get("status")
                            .or_else(|| item.get("state"))
                            .and_then(Value::as_str),
                    ) {
                        observed.insert(id.to_string(), st.to_ascii_lowercase());
                    }
                }
                sources.insert(
                    "cursor-cloud".into(),
                    json!({
                        "wired": true,
                        "authority": "provider",
                        "detail": format!("{} agent(s)", items.len()),
                    }),
                );
            }
            Ok((401 | 403, _)) => {
                sources.insert(
                    "cursor-cloud".into(),
                    json!({"wired": false, "authority": "provider", "reason": "auth-failure"}),
                );
            }
            _ => {
                sources.insert(
                    "cursor-cloud".into(),
                    json!({"wired": false, "authority": "provider", "reason": "transport-failure"}),
                );
            }
        }
    }

    if let Ok(Some((key, org_id, base))) = devin_config() {
        let url = format!("{base}/v3/organizations/{org_id}/sessions");
        match curl_json_request("GET", &url, Some(&key), None, None) {
            Ok((code, body)) if (200..300).contains(&code) => {
                let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let items = parsed
                    .get("items")
                    .or_else(|| parsed.get("sessions"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for item in &items {
                    if let (Some(id), Some(st)) = (
                        item.get("session_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str),
                        item.get("status_enum")
                            .or_else(|| item.get("status"))
                            .or_else(|| item.get("state"))
                            .and_then(Value::as_str),
                    ) {
                        observed.insert(id.to_string(), st.to_ascii_lowercase());
                    }
                }
                sources.insert(
                    "devin-cloud".into(),
                    json!({
                        "wired": true,
                        "authority": "provider",
                        "detail": format!("{} session(s)", items.len()),
                    }),
                );
            }
            Ok((401 | 403, _)) => {
                sources.insert(
                    "devin-cloud".into(),
                    json!({"wired": false, "authority": "provider", "reason": "auth-failure"}),
                );
            }
            _ => {
                sources.insert(
                    "devin-cloud".into(),
                    json!({"wired": false, "authority": "provider", "reason": "transport-failure"}),
                );
            }
        }
    }

    (observed, sources)
}

pub(crate) fn run_cloud_sync(args: &CloudSimpleArgs) -> CommandOutcome {
    let target = match checked_target_dir(&args.target) {
        Ok(t) => t,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let status = match build_status_payload(&target) {
        Ok(s) => s,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let (provider_states, observed_sources) = observe_providers();

    let mut entries = status
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    for row in &mut entries {
        if let Some(tid) = row
            .get("task_id")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            if let Some(st) = provider_states.get(&tid) {
                row["provider_state"] = json!(st);
                row["classification"] = json!(classification_for_provider_state(st));
            }
        }
    }

    let mut merged_sources = status
        .get("sources")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for (k, v) in observed_sources {
        merged_sources.insert(k, v);
    }

    let mut active = Vec::new();
    let mut terminal = Vec::new();
    let mut prs = Vec::new();
    let mut pending_landings = Vec::new();
    let mut ready_landings = Vec::new();
    let mut needs_investigation = Vec::new();

    for row in &entries {
        let pstate = row.get("provider_state").and_then(Value::as_str);
        if is_active_state(pstate) {
            active.push(row.clone());
        } else if is_terminal_state(pstate) {
            terminal.push(row.clone());
        }
        if let Some(pr_url) = row.get("pr_url").and_then(Value::as_str) {
            prs.push(json!({
                "task_id": row.get("task_id").cloned().unwrap_or(Value::Null),
                "pr_url": pr_url,
            }));
        }
        if matches!(
            row.get("landing_state").and_then(Value::as_str),
            Some("prepared" | "branch-pushed")
        ) {
            pending_landings.push(json!({
                "id": row.get("id").cloned().unwrap_or(Value::Null),
                "task_id": row.get("task_id").cloned().unwrap_or(Value::Null),
                "landing_state": row.get("landing_state").cloned().unwrap_or(Value::Null),
                "landing_commit": row.get("landing_commit").cloned().unwrap_or(Value::Null),
                "landing_branch": row.get("landing_branch").cloned().unwrap_or(Value::Null),
            }));
        }
        if row.get("next_command").is_some() {
            ready_landings.push(row.clone());
        }
        if row.get("classification").and_then(Value::as_str) == Some("needs-investigation") {
            needs_investigation.push(row.clone());
        }
    }

    let reg_holders: BTreeMap<String, String> = load_registry(&target)
        .ok()
        .and_then(|r| r.get("entries").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|e| {
            let id = e.get("id").and_then(Value::as_str)?.to_string();
            let holder = e.get("lease_holder").and_then(Value::as_str)?.to_string();
            Some((id, holder))
        })
        .collect();

    let mut renewed = Vec::new();
    let mut released = Vec::new();
    let mut needs_you = Vec::new();
    let mut hub_reconciled = false;
    let hub_status;

    if let Ok((rt, client)) = build_fleet_runtime() {
        match rt.block_on(client.fetch_cloud(false)) {
            Ok(snapshot) => {
                hub_reconciled = true;
                hub_status = "ok";
                merged_sources.insert(
                    "fleet-hub".into(),
                    json!({
                        "wired": true,
                        "authority": "hub",
                        "detail": format!("{} lease(s)", snapshot.leases.len()),
                    }),
                );
                let hub_leases = snapshot.leases;
                for row in &active {
                    let provider = row.get("provider").and_then(Value::as_str).unwrap_or("");
                    if !matches!(provider, "cursor-cloud" | "devin-cloud") {
                        continue;
                    }
                    let Some(task_id) = row.get("task_id").and_then(Value::as_str) else {
                        continue;
                    };
                    let row_id = row.get("id").and_then(Value::as_str).unwrap_or("");
                    let matched = hub_leases.iter().find(|l| {
                        l.get("provider").and_then(Value::as_str) == Some(provider)
                            && l.get("provider_task_id").and_then(Value::as_str) == Some(task_id)
                    });
                    if let (Some(lease_id), Some(holder)) = (
                        matched
                            .and_then(|l| l.get("lease_id"))
                            .and_then(Value::as_str),
                        reg_holders.get(row_id),
                    ) {
                        let dec = rt.block_on(client.renew_cloud(
                            lease_id,
                            Some(holder),
                            CLOUD_BOUND_TTL_SECONDS,
                        ));
                        if dec.granted {
                            renewed.push(json!({
                                "id": row_id,
                                "task_id": task_id,
                                "lease_id": lease_id,
                            }));
                        } else {
                            needs_you.push(json!({
                                "id": row_id,
                                "detail": format!("hub lease renewal refused: {}", dec.reason),
                            }));
                        }
                    }
                }
                for row in &terminal {
                    let provider = row.get("provider").and_then(Value::as_str).unwrap_or("");
                    if !matches!(provider, "cursor-cloud" | "devin-cloud") {
                        continue;
                    }
                    let Some(task_id) = row.get("task_id").and_then(Value::as_str) else {
                        continue;
                    };
                    let row_id = row.get("id").and_then(Value::as_str).unwrap_or("");
                    let matched = hub_leases.iter().find(|l| {
                        l.get("provider").and_then(Value::as_str) == Some(provider)
                            && l.get("provider_task_id").and_then(Value::as_str) == Some(task_id)
                    });
                    if let Some(lease_id) = matched
                        .and_then(|l| l.get("lease_id"))
                        .and_then(Value::as_str)
                    {
                        let holder = reg_holders.get(row_id).map(String::as_str);
                        let state = row
                            .get("classification")
                            .and_then(Value::as_str)
                            .unwrap_or("released");
                        let dec = rt.block_on(client.release_cloud(lease_id, state, holder));
                        if dec.granted {
                            released.push(json!({
                                "id": row_id,
                                "task_id": task_id,
                                "lease_id": lease_id,
                            }));
                        } else {
                            needs_you.push(json!({
                                "id": row_id,
                                "detail": format!("hub lease release refused: {}", dec.reason),
                            }));
                        }
                    }
                }
            }
            Err(err) => {
                hub_status = if err.is_no_hub() {
                    "no-hub"
                } else {
                    "hub-unavailable"
                };
                merged_sources.insert(
                    "fleet-hub".into(),
                    json!({
                        "wired": false,
                        "authority": "hub",
                        "reason": hub_status,
                    }),
                );
                let has_lease_entries = active.iter().chain(terminal.iter()).any(|row| {
                    matches!(
                        row.get("provider").and_then(Value::as_str),
                        Some("cursor-cloud" | "devin-cloud")
                    )
                });
                if hub_status == "hub-unavailable" && has_lease_entries {
                    needs_you.push(json!({
                        "id": Value::Null,
                        "detail": "hub unreachable; cloud leases were not reconciled (read-only fallback)",
                    }));
                }
            }
        }
    } else {
        hub_status = "hub-unavailable";
        merged_sources.insert(
            "fleet-hub".into(),
            json!({
                "wired": false,
                "authority": "hub",
                "reason": hub_status,
            }),
        );
    }

    let mut classification_counts: BTreeMap<String, usize> = [
        "pending",
        "ready-to-land",
        "landed",
        "stale",
        "orphaned",
        "needs-investigation",
    ]
    .into_iter()
    .map(|k| (k.to_string(), 0))
    .collect();
    for row in &entries {
        if let Some(cls) = row.get("classification").and_then(Value::as_str) {
            *classification_counts.entry(cls.to_string()).or_insert(0) += 1;
        }
    }

    let action = if hub_reconciled {
        "reconcile"
    } else {
        "observe-only"
    };

    let payload = json!({
        "schema": SYNC_SCHEMA,
        "action": action,
        "hub_reconciled": hub_reconciled,
        "hub_status": hub_status,
        "target": target.display().to_string(),
        "observed_at": status.get("observed_at").cloned().unwrap_or(Value::Null),
        "stale_ready_hours": status.get("stale_ready_hours").cloned().unwrap_or(json!(6)),
        "sources": Value::Object(merged_sources),
        "prs": prs,
        "pending_landings": pending_landings,
        "ready_landings": ready_landings,
        "active": active.iter().take(100).cloned().collect::<Vec<_>>(),
        "renewed": renewed.iter().take(100).cloned().collect::<Vec<_>>(),
        "released": released.iter().take(100).cloned().collect::<Vec<_>>(),
        "needs_you": needs_you.iter().take(10).cloned().collect::<Vec<_>>(),
        "needs_investigation": needs_investigation,
        "classification_counts": classification_counts,
        "counts": {
            "active": active.len(),
            "renewed": renewed.len(),
            "released": released.len(),
            "needs_you": needs_you.len(),
        },
    });
    if args.json {
        return CommandOutcome::ok(json_pretty(&payload));
    }
    let mut lines = vec![
        format!("cloud sync: {}", target.display()),
        format!("action: {action}"),
    ];
    lines.extend(format_sources_text(&payload["sources"]));
    lines.push(format!(
        "active: {} renewed: {} released: {} needs_you: {}",
        active.len(),
        renewed.len(),
        released.len(),
        needs_you.len()
    ));
    for row in payload["prs"].as_array().into_iter().flatten() {
        lines.push(format!(
            "  pr: task={} {}",
            row.get("task_id").and_then(Value::as_str).unwrap_or(""),
            row.get("pr_url").and_then(Value::as_str).unwrap_or("")
        ));
    }
    for row in payload["ready_landings"].as_array().into_iter().flatten() {
        if let Some(nc) = row.get("next_command").and_then(Value::as_str) {
            lines.push(format!("  ready to collect: {nc}"));
        }
    }
    for row in payload["needs_investigation"]
        .as_array()
        .into_iter()
        .flatten()
    {
        lines.push(format!(
            "  needs-investigation: task={} label={}",
            row.get("task_id").and_then(Value::as_str).unwrap_or(""),
            row.get("label").and_then(Value::as_str).unwrap_or("")
        ));
    }
    for row in payload["needs_you"].as_array().into_iter().flatten() {
        if let Some(detail) = row.get("detail").and_then(Value::as_str) {
            lines.push(format!("  needs-you: {detail}"));
        }
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn emit_launch_outcome(payload: Value, as_json: bool, exit_code: u8) -> CommandOutcome {
    if as_json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    }
    let ok = payload.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let provider = payload
        .get("provider")
        .and_then(Value::as_str)
        .unwrap_or("");
    if ok {
        let mut extra = String::new();
        if let Some(rid) = payload.get("run_id").and_then(Value::as_str) {
            extra.push_str(&format!(" run={rid}"));
        }
        if provider == "devin-cloud" {
            if let Some(url) = payload.get("session_url").and_then(Value::as_str) {
                extra.push_str(&format!(" url={url}"));
            }
        }
        let tid = payload.get("task_id").and_then(Value::as_str).unwrap_or("");
        return CommandOutcome {
            exit_code,
            stdout: Some(format!("launched {provider} task={tid}{extra}")),
            stderr: None,
        };
    }
    let reason = payload
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("launch-failed");
    let mut err_lines = vec![format!("error: {reason}")];
    if let Some(detail) = payload.get("detail").and_then(Value::as_str) {
        err_lines.push(detail.to_string());
    }
    if provider == "devin-cloud" {
        let handles: Vec<String> = ["task_id", "session_url", "launch_tag"]
            .iter()
            .filter_map(|k| {
                payload
                    .get(*k)
                    .and_then(Value::as_str)
                    .map(|v| format!("{k}={v}"))
            })
            .collect();
        if !handles.is_empty() {
            err_lines.push(handles.join(" "));
        }
    }
    CommandOutcome::err(exit_code, err_lines.join("\n"))
}

pub(crate) fn run_cloud_launch(args: &CloudLaunchArgs) -> CommandOutcome {
    let target = match checked_target_dir(&args.target) {
        Ok(t) => t,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let provider = args.provider.as_str();
    if matches!(args.provider, CloudProvider::ClaudeCloud) {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": provider,
                "reason": "conductor-routed-launch",
                "detail": CLAUDE_LAUNCH_REFUSAL_DETAIL,
                "runbook": CLAUDE_RUNBOOK,
            }),
            args.json,
            2,
        );
    }

    let label = match canonicalize_launch_label(&args.label) {
        Ok(l) => l,
        Err(_) => {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": provider,
                    "label": args.label,
                    "reason": "bad-label",
                }),
                args.json,
                2,
            );
        }
    };

    let devin_only =
        args.devin_title.is_some() || !args.devin_tags.is_empty() || args.max_acu_limit.is_some();
    if args.branch.is_some()
        || (!matches!(args.provider, CloudProvider::DevinCloud) && devin_only)
        || (matches!(args.provider, CloudProvider::DevinCloud) && args.auto_create_pr)
    {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": provider,
                "label": label,
                "reason": "unsupported-flag",
            }),
            args.json,
            2,
        );
    }

    if matches!(args.provider, CloudProvider::DevinCloud) {
        if let Err(reason) = validate_devin_options(
            args.devin_title.as_deref(),
            &args.devin_tags,
            args.max_acu_limit,
        ) {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "reason": reason,
                }),
                args.json,
                2,
            );
        }
        let Some(repo_slug) = normalize_repo_slug(&args.repo) else {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "reason": "bad-repo",
                }),
                args.json,
                2,
            );
        };
        let prompt = match read_prompt_file_safe(&args.prompt_file) {
            Ok(p) => p,
            Err(reason) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "reason": reason,
                    }),
                    args.json,
                    2,
                );
            }
        };
        let prompt_hash = sha256_hex(prompt.as_bytes());
        let (api_key, org_id, base_url) = match devin_config() {
            Ok(Some(cfg)) => cfg,
            Ok(None) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": "missing-key",
                    }),
                    args.json,
                    2,
                );
            }
            Err(reason) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": reason,
                    }),
                    args.json,
                    2,
                );
            }
        };
        let launch_tag = format!("brigade:launch:{}", &prompt_hash[..12]);
        let mut tags = args.devin_tags.clone();
        tags.push(launch_tag.clone());
        let mut req_body = json!({
            "prompt": prompt,
            "repos": [repo_slug],
            "tags": tags,
        });
        if let Some(ref title) = args.devin_title {
            req_body["title"] = json!(title);
        }
        if let Some(limit) = args.max_acu_limit {
            req_body["max_acu_limit"] = json!(limit);
        }
        if !preflight_registry(&target) {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "registry-unwritable",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                    "session_url": Value::Null,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        }
        let (fleet_rt, fleet_client) = match build_fleet_runtime() {
            Ok(pair) => pair,
            Err(_) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": "hub-unavailable",
                        "task_id": Value::Null,
                        "run_id": Value::Null,
                        "session_url": Value::Null,
                        "launch_tag": launch_tag,
                    }),
                    args.json,
                    1,
                );
            }
        };
        let repo_url = format!("https://github.com/{repo_slug}");
        let admit_label = lease_label("devin-cloud", &repo_slug, &prompt_hash);
        let admit = fleet_rt.block_on(fleet_client.admit_cloud(CloudAdmitRequest {
            provider: "devin-cloud",
            repo: Some(&repo_url),
            label: Some(&admit_label),
            prompt_hash: Some(&prompt_hash),
            conductor: None,
            ttl_seconds: CLOUD_ADMIT_TTL_SECONDS,
            lease_id: None,
            holder: None,
        }));
        if !admit.granted {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": admit.reason,
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                    "session_url": Value::Null,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        }
        let Some(lease_id) = admit
            .lease
            .as_ref()
            .and_then(|l| l.get("lease_id"))
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "no-lease",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                    "session_url": Value::Null,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        };
        let lease_holder = admit.holder.clone();

        let endpoint = format!("{base_url}/v3/organizations/{org_id}/sessions");
        let resp = curl_json_request("POST", &endpoint, Some(&api_key), None, Some(&req_body));
        let (http_code, body) = match resp {
            Ok(pair) => pair,
            Err("curl-unavailable") => {
                let _ = fleet_rt.block_on(fleet_client.release_cloud(
                    &lease_id,
                    "submit-failed",
                    lease_holder.as_deref(),
                ));
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": "transport-failure",
                        "task_id": Value::Null,
                        "run_id": Value::Null,
                        "session_url": Value::Null,
                        "launch_tag": launch_tag,
                    }),
                    args.json,
                    1,
                );
            }
            Err(_) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": "uncertain",
                        "task_id": Value::Null,
                        "run_id": Value::Null,
                        "session_url": Value::Null,
                        "launch_tag": launch_tag,
                    }),
                    args.json,
                    1,
                );
            }
        };
        if !(200..300).contains(&http_code) {
            let _ = fleet_rt.block_on(fleet_client.release_cloud(
                &lease_id,
                "submit-failed",
                lease_holder.as_deref(),
            ));
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "submit-failed",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                    "session_url": Value::Null,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        }
        let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        let session_id = parsed
            .get("session_id")
            .or_else(|| parsed.get("id"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let session_url = parsed
            .get("url")
            .or_else(|| parsed.get("session_url"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let Some(sid) = session_id else {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "uncertain",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                    "session_url": session_url,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        };
        let bind = fleet_rt.block_on(fleet_client.bind_cloud(
            &lease_id,
            &sid,
            Some(&sid),
            lease_holder.as_deref(),
            Some(CLOUD_BOUND_TTL_SECONDS),
        ));
        if !bind.granted {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "devin-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "bind-failed",
                    "task_id": sid,
                    "run_id": Value::Null,
                    "session_url": session_url,
                    "launch_tag": launch_tag,
                }),
                args.json,
                1,
            );
        }
        let run_id = match register_launched_entry(
            &target,
            "devin-cloud",
            &sid,
            &label,
            &prompt_hash,
            Some(&repo_slug),
            session_url.as_deref(),
            None,
            lease_holder.as_deref(),
        ) {
            Ok(id) => id,
            Err(_) => {
                return emit_launch_outcome(
                    json!({
                        "ok": false,
                        "provider": "devin-cloud",
                        "label": label,
                        "prompt_hash": prompt_hash,
                        "reason": "tracking-failed",
                        "task_id": sid,
                        "run_id": Value::Null,
                        "session_url": session_url,
                        "launch_tag": launch_tag,
                    }),
                    args.json,
                    1,
                );
            }
        };
        return emit_launch_outcome(
            json!({
                "ok": true,
                "provider": "devin-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": Value::Null,
                "task_id": sid,
                "run_id": run_id,
                "session_url": session_url,
                "launch_tag": launch_tag,
            }),
            args.json,
            0,
        );
    }

    // cursor-cloud
    let prompt = match read_prompt_file_safe(&args.prompt_file) {
        Ok(p) => p,
        Err(reason) => {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "cursor-cloud",
                    "label": label,
                    "reason": reason,
                }),
                args.json,
                2,
            );
        }
    };
    let prompt_hash = sha256_hex(prompt.as_bytes());
    let Some(api_key) = cursor_api_key() else {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "missing-key",
            }),
            args.json,
            2,
        );
    };
    let base_url = std::env::var("CURSOR_API_BASE")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "https://api.cursor.com".to_string());
    let canonical_repo = if args.repo.starts_with("https://") || args.repo.starts_with("http://") {
        args.repo.clone()
    } else if let Some(slug) = normalize_repo_slug(&args.repo) {
        format!("https://github.com/{slug}")
    } else {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "bad-repo",
            }),
            args.json,
            2,
        );
    };
    if !preflight_registry(&target) {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "registry-unwritable",
                "task_id": Value::Null,
                "run_id": Value::Null,
            }),
            args.json,
            1,
        );
    }
    let (fleet_rt, fleet_client) = match build_fleet_runtime() {
        Ok(pair) => pair,
        Err(_) => {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "cursor-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "hub-unavailable",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                }),
                args.json,
                1,
            );
        }
    };
    let admit_label = lease_label("cursor-cloud", &canonical_repo, &prompt_hash);
    let admit = fleet_rt.block_on(fleet_client.admit_cloud(CloudAdmitRequest {
        provider: "cursor-cloud",
        repo: Some(&canonical_repo),
        label: Some(&admit_label),
        prompt_hash: Some(&prompt_hash),
        conductor: None,
        ttl_seconds: CLOUD_ADMIT_TTL_SECONDS,
        lease_id: None,
        holder: None,
    }));
    if !admit.granted {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": admit.reason,
                "task_id": Value::Null,
                "run_id": Value::Null,
            }),
            args.json,
            1,
        );
    }
    let Some(lease_id) = admit
        .lease
        .as_ref()
        .and_then(|l| l.get("lease_id"))
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "no-lease",
                "task_id": Value::Null,
                "run_id": Value::Null,
            }),
            args.json,
            1,
        );
    };
    let lease_holder = admit.holder.clone();

    let client_agent_id = new_cursor_client_agent_id();
    let req_body = json!({
        "agentId": client_agent_id,
        "prompt": {"text": prompt},
        "repos": [{"url": canonical_repo}],
        "autoCreatePR": args.auto_create_pr,
    });
    let endpoint = format!("{base_url}/v1/agents");
    let resp = curl_json_request("POST", &endpoint, None, Some(&api_key), Some(&req_body));
    let (http_code, body) = match resp {
        Ok(pair) => pair,
        Err("curl-unavailable") => {
            let _ = fleet_rt.block_on(fleet_client.release_cloud(
                &lease_id,
                "submit-failed",
                lease_holder.as_deref(),
            ));
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "cursor-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "transport-failure",
                    "task_id": Value::Null,
                    "run_id": Value::Null,
                }),
                args.json,
                1,
            );
        }
        Err(_) => {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "cursor-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "uncertain",
                    "task_id": client_agent_id,
                    "run_id": Value::Null,
                }),
                args.json,
                1,
            );
        }
    };
    if !(200..300).contains(&http_code) {
        let _ = fleet_rt.block_on(fleet_client.release_cloud(
            &lease_id,
            "submit-failed",
            lease_holder.as_deref(),
        ));
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "submit-failed",
                "task_id": Value::Null,
                "run_id": Value::Null,
            }),
            args.json,
            1,
        );
    }
    let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    let agent_id = parsed
        .get("agent")
        .and_then(|a| a.get("id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let Some(agent_id) = agent_id else {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "uncertain",
                "task_id": client_agent_id,
                "run_id": Value::Null,
            }),
            args.json,
            1,
        );
    };
    let provider_run_id = parsed
        .get("run")
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let bind = fleet_rt.block_on(fleet_client.bind_cloud(
        &lease_id,
        &agent_id,
        provider_run_id.as_deref(),
        lease_holder.as_deref(),
        Some(CLOUD_BOUND_TTL_SECONDS),
    ));
    if !bind.granted {
        return emit_launch_outcome(
            json!({
                "ok": false,
                "provider": "cursor-cloud",
                "label": label,
                "prompt_hash": prompt_hash,
                "reason": "bind-failed",
                "task_id": agent_id,
                "run_id": Value::Null,
                "provider_run_id": provider_run_id,
            }),
            args.json,
            1,
        );
    }
    let run_id = match register_launched_entry(
        &target,
        "cursor-cloud",
        &agent_id,
        &label,
        &prompt_hash,
        normalize_repo_slug(&args.repo).as_deref(),
        None,
        provider_run_id.as_deref(),
        lease_holder.as_deref(),
    ) {
        Ok(id) => id,
        Err(_) => {
            return emit_launch_outcome(
                json!({
                    "ok": false,
                    "provider": "cursor-cloud",
                    "label": label,
                    "prompt_hash": prompt_hash,
                    "reason": "tracking-failed",
                    "task_id": agent_id,
                    "run_id": Value::Null,
                    "provider_run_id": provider_run_id,
                }),
                args.json,
                1,
            );
        }
    };
    emit_launch_outcome(
        json!({
            "ok": true,
            "provider": "cursor-cloud",
            "label": label,
            "prompt_hash": prompt_hash,
            "reason": Value::Null,
            "task_id": agent_id,
            "run_id": run_id,
            "provider_run_id": provider_run_id,
        }),
        args.json,
        0,
    )
}

fn new_cursor_client_agent_id() -> String {
    let mut b = [0u8; 16];
    let mut filled = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut b).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let digest = sha256_hex(format!("{nanos}:{}", std::process::id()).as_bytes());
        for (i, slot) in b.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&digest[i * 2..i * 2 + 2], 16).unwrap_or(0);
        }
    }
    // Set RFC 4122 version 4 and variant bits.
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "bc-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub(crate) fn run_cloud_diagnostic(
    args: &CloudProviderProbeArgs,
    is_canary: bool,
) -> CommandOutcome {
    if let Err(msg) = checked_target_dir(&args.target) {
        return CommandOutcome::err(2, format!("error: {msg}"));
    }
    let command = if is_canary { "canary" } else { "doctor" };
    let provider = diagnostic_provider_str(args.provider);

    let (configured, reachable, reason, tasks): (bool, bool, Option<&'static str>, Vec<Value>) =
        match args.provider {
            CloudDiagnosticProvider::ClaudeCloud => {
                (true, true, Some("conductor-routed"), Vec::new())
            }
            CloudDiagnosticProvider::CursorCloud => match cursor_api_key() {
                None => (false, false, Some("unconfigured"), Vec::new()),
                Some(key) => {
                    let base = std::env::var("CURSOR_API_BASE")
                        .ok()
                        .map(|s| s.trim().trim_end_matches('/').to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "https://api.cursor.com".to_string());
                    let url = format!("{base}/v1/agents");
                    match curl_json_request("GET", &url, None, Some(&key), None) {
                        Ok((code, body)) if (200..300).contains(&code) => {
                            let parsed: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                            match parsed.get("items").and_then(Value::as_array) {
                                Some(arr) => {
                                    let list = arr.iter().take(20).cloned().collect();
                                    (true, true, None, list)
                                }
                                None => (true, false, Some("invalid-response"), Vec::new()),
                            }
                        }
                        Ok((401 | 403, _)) => (true, false, Some("auth-failure"), Vec::new()),
                        _ => (true, false, Some("transport-failure"), Vec::new()),
                    }
                }
            },
            CloudDiagnosticProvider::DevinCloud => match devin_config() {
                Ok(None) => (false, false, Some("unconfigured"), Vec::new()),
                Err(r) => (false, false, Some(r), Vec::new()),
                Ok(Some((key, _, base))) => {
                    let url = format!("{base}/v3/self");
                    match curl_json_request("GET", &url, Some(&key), None, None) {
                        Ok((code, _)) if (200..300).contains(&code) => {
                            (true, true, None, Vec::new())
                        }
                        Ok((401 | 403, _)) => (true, false, Some("auth-failure"), Vec::new()),
                        _ => (true, false, Some("transport-failure"), Vec::new()),
                    }
                }
            },
            CloudDiagnosticProvider::GrokbotCloud => {
                let hub_url = std::env::var("BRIGADE_FLEET_HUB_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                match hub_url {
                    None => (false, false, Some("unconfigured"), Vec::new()),
                    Some(url) => {
                        let endpoint = format!("{}/v1/whoami", url.trim_end_matches('/'));
                        match curl_json_request("GET", &endpoint, None, None, None) {
                            Ok((code, _)) if (200..300).contains(&code) => {
                                (true, true, None, Vec::new())
                            }
                            Ok((401 | 403, _)) => (true, false, Some("auth-failure"), Vec::new()),
                            _ => (true, false, Some("transport-failure"), Vec::new()),
                        }
                    }
                }
            }
        };

    let mut ok = configured && reachable && reason.is_none();
    let mut result = Map::new();
    result.insert("provider".to_string(), json!(provider));
    result.insert("configured".to_string(), json!(configured));
    result.insert("reachable".to_string(), json!(reachable));
    result.insert("reason".to_string(), json!(reason));
    if matches!(args.provider, CloudDiagnosticProvider::ClaudeCloud) {
        ok = !is_canary;
        result.insert("launch".to_string(), json!("conductor-routine"));
        result.insert("detail".to_string(), json!(CLAUDE_SOURCE_DETAIL));
        result.insert("runbook".to_string(), json!(CLAUDE_RUNBOOK));
    }
    result.insert("ok".to_string(), json!(ok));
    if is_canary {
        result.insert("task_count".to_string(), json!(tasks.len()));
        result.insert("tasks".to_string(), Value::Array(tasks));
        result.insert("apply".to_string(), json!(false));
    }

    let exit_code = if ok { 0 } else { 1 };
    if args.json {
        return CommandOutcome {
            exit_code,
            stdout: Some(json_pretty(&Value::Object(result))),
            stderr: None,
        };
    }
    let mut lines = vec![
        format!("{provider} {command}: {}", if ok { "ok" } else { "fail" }),
        format!("configured: {}", if configured { "yes" } else { "no" }),
        format!("reachable: {}", if reachable { "yes" } else { "no" }),
    ];
    if let Some(r) = reason {
        lines.push(format!("reason: {r}"));
    }
    if is_canary {
        lines.push(format!(
            "task_count: {}",
            result
                .get("task_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        ));
        lines.push("apply: no".to_string());
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

fn packaged_grokbot_packs() -> BTreeMap<&'static str, Value> {
    BTreeMap::from([
        (
            "dot",
            json!({
                "id": "dot",
                "title": "Dot Connector Pack",
                "version": "1",
                "auth_mode": "cloudflare-access",
                "default_bind": "127.0.0.1:8781",
            }),
        ),
        (
            "duet",
            json!({
                "id": "duet",
                "title": "Duet Connector Pack",
                "version": "1",
                "auth_mode": "cloudflare-access",
                "default_bind": "127.0.0.1:8782",
            }),
        ),
    ])
}

pub(crate) fn run_cloud_grokbot(raw_args: &[std::ffi::OsString]) -> CommandOutcome {
    let args: Vec<String> = raw_args
        .iter()
        .map(|s| s.to_string_lossy().to_string())
        .collect();
    let Some(sub) = args.first().map(String::as_str) else {
        return CommandOutcome::err(
            2,
            "error: run cloud grokbot requires a subcommand (pack, serve)",
        );
    };
    if sub == "--help" || sub == "-h" {
        return CommandOutcome::ok(
            "Usage: brigade run cloud grokbot <pack|serve> [OPTIONS]\n\n\
             Subcommands:\n  \
             pack   Inspect and manage first-party Grok Bot connector packs\n  \
             serve  Run the role-scoped Grok Bot MCP listener",
        );
    }

    let retired_subcommands = [
        "dispatch",
        "claim",
        "renew",
        "start",
        "fail",
        "ack-cancel",
        "complete",
        "cancel",
        "expire",
        "status",
        "setup",
        "doctor",
        "canary",
        "install-service",
    ];
    if retired_subcommands.contains(&sub) {
        return CommandOutcome::err(
            2,
            format!(
                "error: run cloud grokbot {sub}: this was removed in {REMOVED_IN}. {REMOVED_REPLACEMENT}"
            ),
        );
    }

    if sub == "serve" {
        let mut pack_val: Option<String> = None;
        let mut has_bearer = false;
        let mut has_client_id = false;
        let mut idx = 1;
        while idx < args.len() {
            match args[idx].as_str() {
                "--pack" => {
                    pack_val = args.get(idx + 1).cloned();
                    idx += 2;
                }
                "--bearer-file" | "--bearer-env" => {
                    has_bearer = true;
                    idx += 2;
                }
                "--client-id" => {
                    has_client_id = true;
                    idx += 2;
                }
                other if other.starts_with("--pack=") => {
                    pack_val = Some(other.trim_start_matches("--pack=").to_string());
                    idx += 1;
                }
                other
                    if other.starts_with("--bearer-file=")
                        || other.starts_with("--bearer-env=") =>
                {
                    has_bearer = true;
                    idx += 1;
                }
                other if other.starts_with("--client-id=") => {
                    has_client_id = true;
                    idx += 1;
                }
                _ => idx += 1,
            }
        }
        let Some(pack) = pack_val.as_deref() else {
            return CommandOutcome::err(
                2,
                format!(
                    "error: run cloud grokbot serve: this was removed in {REMOVED_IN}. {REMOVED_REPLACEMENT}"
                ),
            );
        };
        if !matches!(pack, "dot" | "duet") {
            return CommandOutcome::err(
                2,
                format!(
                    "error: run cloud grokbot serve: this was removed in {REMOVED_IN}. {REMOVED_REPLACEMENT}"
                ),
            );
        }
        if has_bearer {
            return CommandOutcome::err(
                2,
                format!(
                    "error: the {pack} pack takes no bearer; it verifies Cloudflare Access tokens"
                ),
            );
        }
        if has_client_id {
            return CommandOutcome::err(2, "error: Grok Bot listener configuration is invalid");
        }
        return CommandOutcome::err(
            2,
            "error: Grok Bot listener requires pip install brigadestack[connector]. The grokbot extra remains an alias during the removal window",
        );
    }

    if sub == "pack" {
        let Some(pack_cmd) = args.get(1).map(String::as_str) else {
            return CommandOutcome::err(
                2,
                "error: run cloud grokbot pack requires a subcommand (list, show, doctor, canary)",
            );
        };
        if matches!(
            pack_cmd,
            "relay-setup" | "relay-doctor" | "relay" | "install-relay-service"
        ) {
            return CommandOutcome::err(
                2,
                format!(
                    "error: run cloud grokbot pack {pack_cmd}: this was removed in {REMOVED_IN}. {REMOVED_REPLACEMENT}"
                ),
            );
        }
        let mut pack_id: Option<String> = None;
        let mut target_arg: Option<String> = None;
        let mut json_output = false;
        let mut idx = 2;
        while idx < args.len() {
            match args[idx].as_str() {
                "--id" => {
                    pack_id = args.get(idx + 1).cloned();
                    idx += 2;
                }
                "--target" => {
                    target_arg = args.get(idx + 1).cloned();
                    idx += 2;
                }
                "--json" => {
                    json_output = true;
                    idx += 1;
                }
                other if other.starts_with("--id=") => {
                    pack_id = Some(other.trim_start_matches("--id=").to_string());
                    idx += 1;
                }
                other if other.starts_with("--target=") => {
                    target_arg = Some(other.trim_start_matches("--target=").to_string());
                    idx += 1;
                }
                _ => idx += 1,
            }
        }
        let target = match checked_target_dir(Path::new(target_arg.as_deref().unwrap_or("."))) {
            Ok(t) => t,
            Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
        };
        let packs = packaged_grokbot_packs();
        if pack_cmd == "list" {
            let list: Vec<Value> = packs.values().cloned().collect();
            return CommandOutcome::ok(json_pretty(&json!({"packs": list})));
        }
        let Some(pid) = pack_id.as_deref() else {
            return CommandOutcome::err(2, "error: --id is required");
        };
        if pid == "operations-relay" {
            return CommandOutcome::err(
                2,
                format!(
                    "error: run cloud grokbot pack {pid}: this was removed in {REMOVED_IN}. {REMOVED_REPLACEMENT}"
                ),
            );
        }
        let Some(pack_doc) = packs.get(pid) else {
            return CommandOutcome::err(2, format!("error: unknown pack id: {pid}"));
        };
        match pack_cmd {
            "show" => return CommandOutcome::ok(json_pretty(pack_doc)),
            "doctor" => {
                let cfg_path = target
                    .join(".brigade")
                    .join("grokbot")
                    .join(format!("{pid}.json"));
                let configured = cfg_path.is_file();
                let checks = vec![json!({
                    "check": "pack-config",
                    "status": if configured { "ok" } else { "fail" },
                })];
                let exit_code = if configured { 0 } else { 1 };
                return CommandOutcome {
                    exit_code,
                    stdout: Some(if json_output {
                        json_pretty(&json!({"checks": checks}))
                    } else {
                        format!("pack-config: {}", if configured { "ok" } else { "fail" })
                    }),
                    stderr: None,
                };
            }
            "canary" => {
                let cfg_path = target
                    .join(".brigade")
                    .join("grokbot")
                    .join(format!("{pid}.json"));
                let result = if cfg_path.is_file() {
                    json!({"ok": false, "pack_id": pid, "reason": "listener-unreachable"})
                } else {
                    json!({"ok": false, "pack_id": pid, "reason": "not-configured"})
                };
                return CommandOutcome {
                    exit_code: 1,
                    stdout: Some(if json_output {
                        json_pretty(&result)
                    } else {
                        format!(
                            "canary: fail\nreason: {}",
                            result["reason"].as_str().unwrap_or("unknown")
                        )
                    }),
                    stderr: None,
                };
            }
            _ => {
                return CommandOutcome::err(
                    2,
                    format!("error: unknown Grok Bot pack command: {pack_cmd}"),
                );
            }
        }
    }

    CommandOutcome::err(2, format!("error: unknown Grok Bot command: {sub}"))
}
