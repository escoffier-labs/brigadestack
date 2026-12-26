//! `brigade fleet` CLI wiring over `brigade-fleet-client`.
//!
//! Implemented subcommands: `status`, `claims` (list + `--acquire`,
//! `--heartbeat`, `--release`), `sessions` (read-only), `nodes list`.
//! All other subcommands and unported flags stay on the explicit `NotPorted`
//! path (exit 3).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use brigade_fleet_client::claims::{
    ClaimDecision, ClaimLabels, ClaimOptions, ClaimReason, DEFAULT_CLAIM_TTL_SECONDS,
    validate_opaque_label,
};
use brigade_fleet_client::node::node_id_is_claimable;
use brigade_fleet_client::{Env, FleetClient, FleetError};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

#[derive(Debug, Args)]
pub struct FleetArgs {
    #[command(subcommand)]
    pub command: FleetCommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Show latest run state per node from the fleet hub.
    Status(FleetStatusArgs),
    /// List active repo claims held on the fleet hub.
    Claims(Box<FleetClaimsArgs>),
    /// Show interactive sessions from the fleet hub.
    Sessions(FleetSessionsArgs),
    /// Inspect enrolled fleet hub nodes.
    Nodes(FleetNodesArgs),
    /// Unported `fleet` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct FleetStatusArgs {
    /// Include terminal runs.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FleetClaimsArgs {
    /// Include expired claims.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// Acquire TARGET for an external harness session.
    #[arg(long, value_name = "TARGET")]
    pub acquire: Option<String>,
    /// Renew the live claim on TARGET. Requires --holder from --acquire.
    #[arg(long, value_name = "TARGET")]
    pub heartbeat: Option<String>,
    /// Release the hub claim on TARGET.
    #[arg(long, value_name = "TARGET")]
    pub release: Option<String>,
    /// With --release: treat TARGET as a workspace directory.
    #[arg(long)]
    pub path: bool,
    /// With --release: release even when another node or live lock holds it.
    #[arg(long)]
    pub force: bool,
    /// With --release: release as this owner node identity.
    #[arg(long, value_name = "NODE_ID")]
    pub node: Option<String>,
    /// Fencing token printed by --acquire. Required for --heartbeat and session --release.
    #[arg(long, value_name = "HOLDER")]
    pub holder: Option<String>,
    /// With --release --holder: publish this terminal event when the holder matches.
    #[arg(
        long,
        value_name = "OUTCOME",
        value_parser = ["external.completed", "external.failed", "external.canceled"]
    )]
    pub outcome: Option<String>,
    /// Opaque harness label for --acquire or --outcome.
    #[arg(long)]
    pub harness: Option<String>,
    /// Opaque role label for --acquire or --outcome.
    #[arg(long)]
    pub role: Option<String>,
    /// Opaque job label for --acquire or --outcome.
    #[arg(long)]
    pub job: Option<String>,
    /// Opaque session label for --acquire or --outcome.
    #[arg(long)]
    pub session: Option<String>,
    /// Claim TTL in seconds for --acquire or --heartbeat.
    #[arg(long)]
    pub ttl: Option<i64>,
}

#[derive(Debug, Args)]
pub struct FleetSessionsArgs {
    /// Include ended and expired sessions.
    #[arg(long)]
    pub all: bool,
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    /// List read-only browser sessions (not ported yet).
    #[arg(long)]
    pub dashboard: bool,
    /// Revoke one browser session (not ported yet).
    #[arg(long, value_name = "SESSION_ID")]
    pub revoke: Option<String>,
    /// Dashboard page cursor (not ported yet).
    #[arg(long, value_name = "SESSION_ID")]
    pub after: Option<String>,
}

#[derive(Debug, Args)]
pub struct FleetNodesArgs {
    #[command(subcommand)]
    pub command: FleetNodesCommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetNodesCommand {
    /// List enrolled nodes (revoked ones flagged).
    List(FleetNodesListArgs),
    /// Unported `fleet nodes` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct FleetNodesListArgs {
    /// Emit JSON instead of a table.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &FleetArgs) -> CommandOutcome {
    match &args.command {
        FleetCommand::Status(a) => run_status(a),
        FleetCommand::Claims(a) => run_claims(a),
        FleetCommand::Sessions(a) => run_sessions(a),
        FleetCommand::Nodes(a) => match &a.command {
            FleetNodesCommand::List(list_args) => run_nodes_list(list_args),
            FleetNodesCommand::Unported(rest) => not_ported_subcommand("fleet nodes", rest),
        },
        FleetCommand::Unported(rest) => not_ported_subcommand("fleet", rest),
    }
}

fn with_client<T, F, Fut>(f: F) -> Result<T, CommandOutcome>
where
    F: FnOnce(FleetClient) -> Fut,
    Fut: std::future::Future<Output = Result<T, FleetError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| CommandOutcome::err(1, format!("error: runtime init failed: {err}")))?;
    rt.block_on(async move {
        let env = Env::from_process();
        let client = FleetClient::from_env(&env)?;
        f(client).await
    })
    .map_err(|err| CommandOutcome::err(1, format!("error: {err}")))
}

fn safe_cell(value: &str) -> String {
    value
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn str_field(row: &Value, key: &str) -> String {
    row.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map_or_else(|| "-".to_string(), safe_cell)
}

fn render_table(headers: &[&str], rows: &[Vec<String>], empty_note: &str) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.len());
            }
        }
    }
    let mut lines = Vec::with_capacity(rows.len() + 2);
    let header_line = headers
        .iter()
        .enumerate()
        .map(|(i, h)| format!("{h:<width$}", width = widths[i]))
        .collect::<Vec<_>>()
        .join("  ");
    lines.push(header_line);
    for row in rows {
        let line = row
            .iter()
            .enumerate()
            .map(|(i, cell)| format!("{cell:<width$}", width = widths[i]))
            .collect::<Vec<_>>()
            .join("  ");
        lines.push(line);
    }
    if rows.is_empty() {
        lines.push(empty_note.to_string());
    }
    lines.join("\n")
}

fn run_status(args: &FleetStatusArgs) -> CommandOutcome {
    let include_all = args.all;
    let (runs, preference) = match with_client(|client| async move {
        let runs = client.fetch_status(include_all).await?;
        let preference = client.fetch_run_preference().await.ok().unwrap_or_default();
        Ok((runs, preference))
    }) {
        Ok(res) => res,
        Err(out) => return out,
    };

    if args.json {
        let payload = json!({
            "preference": Value::Object(preference),
            "runs": runs,
            "warning": Value::Null,
        });
        return CommandOutcome::ok(json_pretty(&payload));
    }

    let headers = [
        "node",
        "repo",
        "run_id",
        "seat/harness",
        "state",
        "exit",
        "ts",
    ];
    let rows: Vec<Vec<String>> = runs
        .iter()
        .map(|row| {
            let node = str_field(row, "node_id");
            let node_short: String = node.chars().take(12).collect();
            let seat = [
                row.get("seat")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
                row.get("harness")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty()),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("/");
            let seat_cell = if seat.is_empty() {
                "-".to_string()
            } else {
                safe_cell(&seat)
            };
            let exit_cell = match row.get("exit_status") {
                None | Some(Value::Null) => "-".to_string(),
                Some(v) => safe_cell(&v.to_string()),
            };
            vec![
                node_short,
                str_field(row, "repo"),
                str_field(row, "run_id"),
                seat_cell,
                str_field(row, "state"),
                exit_cell,
                str_field(row, "ts"),
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no active fleet runs)"))
}

fn run_claims(args: &FleetClaimsArgs) -> CommandOutcome {
    let action_count = usize::from(args.acquire.is_some())
        + usize::from(args.heartbeat.is_some())
        + usize::from(args.release.is_some());
    if action_count > 1 {
        return CommandOutcome::err(
            2,
            "error: --acquire, --heartbeat, and --release are mutually exclusive",
        );
    }
    if args.release.is_none() && (args.force || args.path || args.node.is_some()) {
        return CommandOutcome::err(
            2,
            "error: --force, --path, and --node require --release <target>",
        );
    }
    if args.holder.is_some() && (args.force || args.path || args.node.is_some()) {
        return CommandOutcome::err(
            2,
            "error: --holder cannot be combined with --force, --path, or --node",
        );
    }
    if args.outcome.is_some() && (args.release.is_none() || args.holder.is_none()) {
        return CommandOutcome::err(
            2,
            "error: --outcome requires --release <target> and --holder",
        );
    }
    if let Some(target) = args.acquire.as_deref() {
        return run_claims_acquire(target, args);
    }
    if let Some(target) = args.heartbeat.as_deref() {
        return run_claims_heartbeat(target, args);
    }
    if let Some(target) = args.release.as_deref() {
        if let Some(holder) = args.holder.as_deref() {
            return run_claims_release_session(target, holder, args);
        }
        return run_claims_release_operator(target, args);
    }

    let include_all = args.all;
    let claims = match with_client(|client| async move { client.fetch_claims(include_all).await }) {
        Ok(c) => c,
        Err(out) => return out,
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({ "claims": claims })));
    }

    let headers = [
        "target",
        "node",
        "conductor",
        "harness",
        "session",
        "acquired",
        "expires",
    ];
    let rows: Vec<Vec<String>> = claims
        .iter()
        .map(|claim| {
            let node = str_field(claim, "owner_node");
            let node_short: String = node.chars().take(12).collect();
            let mut expires = str_field(claim, "expires_at");
            if claim.get("expired").and_then(Value::as_bool) == Some(true) {
                expires.push_str(" (expired)");
            }
            vec![
                str_field(claim, "target"),
                node_short,
                str_field(claim, "owner_conductor"),
                str_field(claim, "harness"),
                str_field(claim, "session"),
                str_field(claim, "acquired_at"),
                expires,
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no active fleet claims)"))
}

fn py_repr(value: &str) -> String {
    if value.contains('\'') && !value.contains('"') {
        format!("\"{value}\"")
    } else {
        format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
    }
}

fn parse_ttl(ttl: Option<i64>) -> Result<u64, CommandOutcome> {
    match ttl {
        None => Ok(DEFAULT_CLAIM_TTL_SECONDS),
        Some(v) if v > 0 => Ok(v as u64),
        Some(_) => Err(CommandOutcome::err(
            2,
            "error: --ttl must be a positive integer",
        )),
    }
}

fn validate_session_labels(args: &FleetClaimsArgs) -> Result<ClaimLabels, CommandOutcome> {
    let harness = validate_opaque_label("harness", args.harness.as_deref())
        .map_err(|msg| CommandOutcome::err(2, format!("error: {msg}")))?;
    let role = validate_opaque_label("role", args.role.as_deref())
        .map_err(|msg| CommandOutcome::err(2, format!("error: {msg}")))?;
    let job = validate_opaque_label("job", args.job.as_deref())
        .map_err(|msg| CommandOutcome::err(2, format!("error: {msg}")))?;
    let session = validate_opaque_label("session", args.session.as_deref())
        .map_err(|msg| CommandOutcome::err(2, format!("error: {msg}")))?;
    Ok(ClaimLabels {
        harness,
        role,
        job,
        session,
    })
}

fn format_claim_failure(decision: &ClaimDecision, what: &str) -> Option<String> {
    match decision.reason {
        ClaimReason::NoHub => Some(
            "error: no fleet hub configured (~/.brigade/fleet.toml [fleet] hub_url)".to_string(),
        ),
        ClaimReason::NoIdentity => Some(format!(
            "error: no usable fleet node identity ({}); initialize this machine's identity with `brigade node --machine`",
            decision.detail.as_deref().unwrap_or("unknown")
        )),
        ClaimReason::AuthFailed => Some(format!(
            "error: fleet hub rejected this node's credentials ({}); enroll this machine with 'brigade fleet nodes add <node_id>' and set [fleet] node_token_file",
            decision.detail.as_deref().unwrap_or("")
        )),
        ClaimReason::HubUnavailable => {
            let mut detail = decision.detail.clone().unwrap_or_default();
            if detail.contains("'holder'")
                || detail.contains("'scope'")
                || detail.contains("'action'")
            {
                detail.push_str(" (this fleet hub predates token-less release; upgrade it)");
            }
            Some(format!("error: fleet hub claim {what} failed: {detail}"))
        }
        ClaimReason::Invalid => Some(format!(
            "error: {}",
            decision.detail.as_deref().unwrap_or("invalid")
        )),
        _ if !decision.granted
            && !matches!(decision.reason, ClaimReason::Held | ClaimReason::Missing) =>
        {
            let reason = if decision.reason == ClaimReason::Quota {
                format!(
                    "active claim quota: {}",
                    decision.detail.as_deref().unwrap_or("")
                )
            } else {
                decision.reason.as_str().to_string()
            };
            Some(format!("error: fleet hub claim {what} refused: {reason}"))
        }
        _ => None,
    }
}

fn run_claim_async<T, F, Fut>(f: F) -> Result<T, CommandOutcome>
where
    F: FnOnce(Env, Result<FleetClient, FleetError>) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| CommandOutcome::err(1, format!("error: runtime init failed: {err}")))?;
    Ok(rt.block_on(async move {
        let env = Env::from_process();
        let client = FleetClient::from_env(&env);
        f(env, client).await
    }))
}

fn run_claims_acquire(target: &str, args: &FleetClaimsArgs) -> CommandOutcome {
    let harness_raw = args.harness.as_deref().unwrap_or("");
    let session_raw = args.session.as_deref().unwrap_or("");
    if harness_raw.is_empty() || session_raw.is_empty() {
        return CommandOutcome::err(2, "error: --acquire requires --harness and --session");
    }
    let labels = match validate_session_labels(args) {
        Ok(l) => l,
        Err(out) => return out,
    };
    let ttl_seconds = match parse_ttl(args.ttl) {
        Ok(t) => t,
        Err(out) => return out,
    };
    let holder_arg = args.holder.clone();
    let target_owned = target.to_string();
    let options = ClaimOptions {
        ttl_seconds: Some(ttl_seconds),
        labels: labels.clone(),
        ..ClaimOptions::default()
    };

    let decision = match run_claim_async(|_env, client_res| async move {
        match client_res {
            Ok(client) => {
                client
                    .acquire_claim(&target_owned, holder_arg.as_deref(), &options)
                    .await
            }
            Err(err) => ClaimDecision::from_error(&err, holder_arg.as_deref()),
        }
    }) {
        Ok(d) => d,
        Err(out) => return out,
    };

    if decision.reason != ClaimReason::Quota {
        if let Some(msg) = format_claim_failure(&decision, "acquire") {
            return CommandOutcome::err(1, msg);
        }
    }

    let json_out = if args.json {
        Some(json_pretty(&json!({
            "target": target,
            "granted": decision.granted,
            "reason": decision.reason.as_str(),
            "holder": decision.holder,
            "claim": decision.claim,
            "owner": decision.owner,
        })))
    } else {
        None
    };

    if decision.granted {
        if let Some(out) = json_out {
            return CommandOutcome::ok(out);
        }
        let harness = labels.harness.as_deref().unwrap_or(harness_raw);
        let session = labels.session.as_deref().unwrap_or(session_raw);
        let holder_line = decision.holder.as_deref().unwrap_or("");
        return CommandOutcome::ok(format!(
            "acquired claim on {} harness {harness} session {session}\nholder token (shown once; the hub never lists it; pass it to --heartbeat / --release):\n{holder_line}",
            py_repr(target)
        ));
    }

    if let Some(out) = json_out {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(out),
            stderr: None,
        };
    }
    if let Some(msg) = format_claim_failure(&decision, "acquire") {
        return CommandOutcome::err(1, msg);
    }
    let owner = decision
        .owner
        .as_ref()
        .and_then(|o| o.get("owner_node"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    CommandOutcome::err(
        1,
        format!(
            "error: claim on {} is held by node {owner}",
            py_repr(target)
        ),
    )
}

fn run_claims_heartbeat(target: &str, args: &FleetClaimsArgs) -> CommandOutcome {
    let Some(holder) = args.holder.as_deref().filter(|h| !h.is_empty()) else {
        return CommandOutcome::err(2, "error: --heartbeat requires --holder");
    };
    let ttl_seconds = match parse_ttl(args.ttl) {
        Ok(t) => t,
        Err(out) => return out,
    };
    let target_owned = target.to_string();
    let holder_owned = holder.to_string();
    let options = ClaimOptions {
        ttl_seconds: Some(ttl_seconds),
        ..ClaimOptions::default()
    };

    let decision = match run_claim_async(|_env, client_res| async move {
        match client_res {
            Ok(client) => {
                client
                    .renew_claim(&target_owned, &holder_owned, &options)
                    .await
            }
            Err(err) => ClaimDecision::from_error(&err, Some(&holder_owned)),
        }
    }) {
        Ok(d) => d,
        Err(out) => return out,
    };

    if let Some(msg) = format_claim_failure(&decision, "renew") {
        return CommandOutcome::err(1, msg);
    }

    let json_out = if args.json {
        Some(json_pretty(&json!({
            "target": target,
            "renewed": decision.granted,
            "claim": decision.claim,
            "owner": decision.owner,
        })))
    } else {
        None
    };

    if decision.granted {
        if let Some(out) = json_out {
            return CommandOutcome::ok(out);
        }
        return CommandOutcome::ok(format!("renewed claim on {}", py_repr(target)));
    }

    if let Some(out) = json_out {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(out),
            stderr: None,
        };
    }
    CommandOutcome::err(
        1,
        format!(
            "error: claim on {} is held or the holder token does not match",
            py_repr(target)
        ),
    )
}

fn run_claims_release_session(
    target: &str,
    holder: &str,
    args: &FleetClaimsArgs,
) -> CommandOutcome {
    if args.outcome.is_some()
        && (args.harness.as_deref().unwrap_or("").is_empty()
            || args.session.as_deref().unwrap_or("").is_empty())
    {
        return CommandOutcome::err(2, "error: --outcome requires --harness and --session");
    }
    let labels = if args.outcome.is_some() {
        match validate_session_labels(args) {
            Ok(l) => l,
            Err(out) => return out,
        }
    } else {
        ClaimLabels {
            harness: args.harness.clone(),
            role: args.role.clone(),
            job: args.job.clone(),
            session: args.session.clone(),
        }
    };

    let target_owned = target.to_string();
    let holder_owned = holder.to_string();
    let outcome_arg = args.outcome.clone();
    let labels_for_event = labels.clone();

    let (decision, published, outcome_failed) =
        match run_claim_async(|_env, client_res| async move {
            let client = match client_res {
                Ok(c) => c,
                Err(err) => {
                    return (
                        ClaimDecision::from_error(&err, Some(&holder_owned)),
                        None,
                        false,
                    );
                }
            };
            let decision = client
                .release_claim(
                    &target_owned,
                    Some(&holder_owned),
                    false,
                    &ClaimOptions::default(),
                )
                .await;
            let mut published = None;
            let mut outcome_failed = false;
            if decision.granted {
                if let Some(state) = outcome_arg.as_deref() {
                    if client
                        .report_external_event(&target_owned, &labels_for_event, state)
                        .await
                    {
                        published = Some(state.to_string());
                    } else {
                        outcome_failed = true;
                    }
                }
            }
            (decision, published, outcome_failed)
        }) {
            Ok(res) => res,
            Err(out) => return out,
        };

    if !(args.json && decision.reason == ClaimReason::StaleHolder) {
        if let Some(msg) = format_claim_failure(&decision, "release") {
            return CommandOutcome::err(1, msg);
        }
    }

    let json_out = if args.json {
        Some(json_pretty(&json!({
            "target": target,
            "released": decision.granted,
            "reason": decision.reason.as_str(),
            "forced": false,
            "claim": decision.claim,
            "owner": decision.owner,
            "outcome": published,
        })))
    } else {
        None
    };

    let stale_err = if args.json && decision.reason == ClaimReason::StaleHolder {
        format_claim_failure(&decision, "release")
    } else if outcome_failed {
        Some(format!(
            "warning: released claim on {} but failed to deliver external outcome event",
            py_repr(target)
        ))
    } else {
        None
    };

    if decision.granted {
        if let Some(out) = json_out {
            return CommandOutcome {
                exit_code: 0,
                stdout: Some(out),
                stderr: stale_err,
            };
        }
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(format!("released claim on {}", py_repr(target))),
            stderr: stale_err,
        };
    }

    if let Some(out) = json_out {
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(out),
            stderr: stale_err,
        };
    }
    CommandOutcome::err(
        1,
        format!(
            "error: claim on {} is held or the holder token does not match",
            py_repr(target)
        ),
    )
}

fn find_workspace_for_path(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".brigade").join("node.toml").is_file() {
            return Some(dir.to_path_buf());
        }
        cur = dir.parent();
    }
    None
}

fn normalize_git_remote_key(remote: &str) -> Option<String> {
    let trimmed = remote.trim();
    if trimmed.is_empty() {
        return None;
    }
    // scp-like git@host:owner/repo.git
    let (host, rest) = if !trimmed.contains("://") && trimmed.contains(':') {
        let (lhs, rhs) = trimmed.split_once(':')?;
        let host = lhs.rsplit('@').next().unwrap_or(lhs).to_ascii_lowercase();
        (host, rhs)
    } else {
        let without_scheme = trimmed
            .split_once("://")
            .map_or(trimmed, |(_, after)| after);
        let (auth, path) = without_scheme
            .split_once('/')
            .unwrap_or((without_scheme, ""));
        let host = auth.rsplit('@').next().unwrap_or(auth).to_ascii_lowercase();
        (host, path)
    };
    let mut path = rest.trim_matches('/').to_string();
    if path.to_ascii_lowercase().ends_with(".git") {
        path.truncate(path.len() - 4);
        path = path.trim_end_matches('/').to_string();
    }
    if host.is_empty() || path.is_empty() {
        return None;
    }
    if matches!(
        host.as_str(),
        "github.com" | "gist.github.com" | "gitlab.com" | "bitbucket.org"
    ) {
        path = path.to_ascii_lowercase();
    }
    if host == "github.com" {
        Some(path)
    } else {
        Some(format!("{host}/{path}"))
    }
}

fn git_ceiling_directories() -> Vec<PathBuf> {
    let mut ceilings = Vec::new();
    let Some(raw) = std::env::var_os("GIT_CEILING_DIRECTORIES") else {
        return ceilings;
    };
    let mut resolve = true;
    for entry in std::env::split_paths(&raw) {
        if entry.as_os_str().is_empty() {
            resolve = false;
            continue;
        }
        if !entry.is_absolute() {
            continue;
        }
        let path = if resolve {
            entry.canonicalize().unwrap_or(entry)
        } else {
            entry
        };
        ceilings.push(path);
    }
    ceilings
}

fn inside_git_checkout(cwd: &Path) -> bool {
    let start = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let ceilings = git_ceiling_directories();
    let mut cur = Some(start.as_path());
    while let Some(dir) = cur {
        if dir != start.as_path() && ceilings.iter().any(|c| c == dir) {
            return false;
        }
        if dir.join(".git").exists() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn run_git_with_timeout(
    cwd: &Path,
    args: &[&str],
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = ProcessCommand::new("git")
        .args(args)
        .current_dir(cwd)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "git timed out",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn resolve_claim_target_for_workspace(
    workspace: &Path,
    home_target: &Path,
) -> Result<String, String> {
    if let Some(enclosing) = find_workspace_for_path(workspace) {
        let resolved_enc = enclosing.canonicalize().unwrap_or(enclosing);
        let resolved_home = home_target
            .canonicalize()
            .unwrap_or_else(|_| home_target.to_path_buf());
        if resolved_enc != resolved_home {
            if let Some(name) = resolved_enc.file_name().and_then(|s| s.to_str()) {
                if !name.is_empty() {
                    return Ok(name.to_string());
                }
            }
        }
    }
    let timeout = std::time::Duration::from_secs(5);
    let rev = match run_git_with_timeout(
        workspace,
        &[
            "rev-parse",
            "--show-toplevel",
            "--git-dir",
            "--git-common-dir",
        ],
        timeout,
    ) {
        Ok(out) => Some(out),
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound && !inside_git_checkout(workspace) =>
        {
            None
        }
        Err(err) => {
            return Err(format!(
                "cannot determine the claim target for {}: git failed ({err})",
                workspace.display()
            ));
        }
    };
    if let Some(out) = rev {
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("not a git repository") {
                let detail = stderr.trim();
                let msg = if detail.is_empty() {
                    format!("exit {}", out.status.code().unwrap_or(1))
                } else {
                    detail.to_string()
                };
                return Err(format!(
                    "cannot determine the claim target for {}: git failed ({msg})",
                    workspace.display()
                ));
            }
        } else {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let lines: Vec<&str> = stdout.lines().collect();
            if lines.len() != 3 {
                return Err(format!(
                    "cannot determine the claim target for {}: git failed (unexpected output)",
                    workspace.display()
                ));
            }
            let toplevel = PathBuf::from(lines[0]);
            let git_dir = workspace.join(lines[1]);
            let common_dir = workspace.join(lines[2]);
            let linked = git_dir.canonicalize().ok() != common_dir.canonicalize().ok();
            let top_name = toplevel
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let remote_out =
                run_git_with_timeout(&toplevel, &["ls-remote", "--get-url", "origin"], timeout)
                    .map_err(|e| {
                        format!(
                            "cannot determine the claim target for {}: git failed ({e})",
                            workspace.display()
                        )
                    })?;
            if !remote_out.status.success() {
                return Err(format!(
                    "cannot determine the claim target for {}: git failed ({})",
                    workspace.display(),
                    String::from_utf8_lossy(&remote_out.stderr).trim()
                ));
            }
            let url = String::from_utf8_lossy(&remote_out.stdout)
                .trim()
                .to_string();
            if !url.is_empty() && url != "origin" {
                let key = normalize_git_remote_key(&url).ok_or_else(|| {
                    format!(
                        "cannot determine the claim target for {}: the origin remote is not usable",
                        workspace.display()
                    )
                })?;
                return Ok(if linked && !top_name.is_empty() {
                    format!("{key}@{top_name}")
                } else {
                    key
                });
            }
            if !top_name.is_empty() {
                return Ok(top_name);
            }
        }
    }
    Ok(workspace
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string())
}

fn workspace_from_run_dir(raw_run_dir: &str) -> Result<PathBuf, String> {
    if raw_run_dir.is_empty() {
        return Err("the claim records no run directory".to_string());
    }
    let run_dir = expand_user(Path::new(raw_run_dir));
    if !run_dir.is_dir() {
        return Err(format!(
            "its run directory {raw_run_dir} does not exist on this machine"
        ));
    }
    let meta: Option<Value> = std::fs::read_to_string(run_dir.join("run.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok());
    let resolved = meta
        .as_ref()
        .and_then(|m| m.get("lock_workspace").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(|s| expand_user(Path::new(s)))
        .or_else(|| {
            let canon = run_dir.canonicalize().unwrap_or_else(|_| run_dir.clone());
            let parent = canon.parent()?;
            let grandparent = parent.parent()?;
            if parent.file_name().and_then(|s| s.to_str()) == Some("runs")
                && grandparent.file_name().and_then(|s| s.to_str()) == Some(".brigade")
            {
                grandparent.parent().map(Path::to_path_buf)
            } else {
                None
            }
        })
        .or_else(|| {
            meta.as_ref()
                .and_then(|m| m.get("cwd").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map(|s| expand_user(Path::new(s)))
        });
    match resolved {
        Some(ws) if ws.is_dir() => Ok(ws.canonicalize().unwrap_or(ws)),
        Some(ws) => Err(format!(
            "its recorded workspace {} does not exist on this machine",
            ws.display()
        )),
        None => Err(format!(
            "its run directory {raw_run_dir} has no readable run.json naming its workspace and is not under a <workspace>/.brigade/runs layout"
        )),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RunLockVerdict {
    Absent,
    Dead,
    Live,
    Invalid,
}

fn pid_is_active(pid: u64) -> Option<bool> {
    if pid == 0 {
        return Some(false);
    }
    #[cfg(target_os = "linux")]
    {
        Some(Path::new("/proc").join(pid.to_string()).exists())
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Some(
            ProcessCommand::new("kill")
                .args(["-0", &pid.to_string()])
                .status()
                .map(|s| s.success())
                .unwrap_or(true),
        )
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        let output = match ProcessCommand::new("tasklist")
            .args(["/FI", &filter, "/NH", "/FO", "CSV"])
            .output()
        {
            Ok(o) if o.status.success() => o,
            _ => return None,
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let needle = format!(",\"{pid}\",");
        Some(text.contains(&needle))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        None
    }
}

fn inspect_single_run_lock(lock_path: &Path) -> RunLockVerdict {
    let meta = match std::fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return RunLockVerdict::Absent,
        Err(_) => return RunLockVerdict::Invalid,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return RunLockVerdict::Invalid;
    }
    let owner_path = lock_path.join("owner.json");
    let owner_meta = match std::fs::symlink_metadata(&owner_path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
        _ => return RunLockVerdict::Invalid,
    };
    let _ = owner_meta;
    let text = match std::fs::read_to_string(&owner_path) {
        Ok(t) => t,
        Err(_) => return RunLockVerdict::Invalid,
    };
    let owner: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return RunLockVerdict::Invalid,
    };
    let Some(pid) = owner.get("pid").and_then(Value::as_u64) else {
        return RunLockVerdict::Invalid;
    };
    match pid_is_active(pid) {
        Some(true) => RunLockVerdict::Live,
        Some(false) => RunLockVerdict::Dead,
        None => RunLockVerdict::Invalid,
    }
}

fn brigade_worktree_root() -> PathBuf {
    let raw = expand_user(Path::new("~/.cache/brigade/worktrees"));
    raw.canonicalize().unwrap_or(raw)
}

fn inspect_run_lock(workspace: &Path) -> RunLockVerdict {
    let mut candidates = vec![workspace.join(".brigade").join("run.lock")];
    let wt_root = brigade_worktree_root();
    if let (Some(parent), Some(name)) = (workspace.parent(), workspace.file_name()) {
        let resolved_parent = parent
            .canonicalize()
            .unwrap_or_else(|_| parent.to_path_buf());
        if resolved_parent == wt_root {
            candidates.push(
                resolved_parent
                    .join(".run-locks")
                    .join(name)
                    .join("run.lock"),
            );
        }
    }
    let mut saw_dead = false;
    for path in candidates {
        match inspect_single_run_lock(&path) {
            RunLockVerdict::Live => return RunLockVerdict::Live,
            RunLockVerdict::Invalid => return RunLockVerdict::Invalid,
            RunLockVerdict::Dead => saw_dead = true,
            RunLockVerdict::Absent => {}
        }
    }
    if saw_dead {
        RunLockVerdict::Dead
    } else {
        RunLockVerdict::Absent
    }
}

fn run_claims_release_operator(raw_target: &str, args: &FleetClaimsArgs) -> CommandOutcome {
    let env = Env::from_process();
    let mut workspace: Option<PathBuf> = None;
    let target = if args.path {
        let candidate = expand_user(Path::new(raw_target));
        if !candidate.is_dir() {
            return CommandOutcome::err(
                1,
                format!("error: --path target is not a directory: {raw_target}"),
            );
        }
        let ws = candidate.canonicalize().unwrap_or(candidate);
        let home_target = match env.home_identity_target() {
            Ok(h) => h.canonicalize().unwrap_or(h),
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        };
        if let Some(enclosing) = find_workspace_for_path(&ws) {
            let enclosing = enclosing.canonicalize().unwrap_or(enclosing);
            if enclosing != ws && enclosing != home_target {
                return CommandOutcome::err(
                    1,
                    format!(
                        "error: {} is inside the workspace {}; pass that workspace path instead",
                        ws.display(),
                        enclosing.display()
                    ),
                );
            }
        }
        let resolved_key = match resolve_claim_target_for_workspace(&ws, &home_target) {
            Ok(k) => k,
            Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
        };
        workspace = Some(ws);
        resolved_key
    } else {
        raw_target.to_string()
    };

    let local_node = brigade_fleet_client::node::resolve_node_id(&env);
    if let Some(node_override) = args.node.as_deref() {
        if !node_id_is_claimable(node_override) {
            return CommandOutcome::err(
                1,
                format!(
                    "error: --node {} is not a usable fleet node identity",
                    py_repr(node_override)
                ),
            );
        }
        if node_override != local_node && !args.force {
            return CommandOutcome::err(
                1,
                format!(
                    "error: --node {node_override} is not this node's identity ({local_node}); releasing another node's claim requires --force"
                ),
            );
        }
    }
    let node_id = args.node.clone().unwrap_or(local_node);
    if !node_id_is_claimable(&node_id) {
        return CommandOutcome::err(
            1,
            format!(
                "error: no usable fleet node identity ({node_id}); initialize this machine's identity with `brigade node --machine`"
            ),
        );
    }

    let mut inspected_acquired_at: Option<String> = None;
    if !args.force {
        let target_probe = target.clone();
        let node_probe = node_id.clone();
        let probe = match run_claim_async(|_env, client_res| async move {
            match client_res {
                Ok(client) => {
                    client
                        .inspect_claim(
                            &target_probe,
                            &ClaimOptions {
                                node_id: Some(node_probe),
                                ..ClaimOptions::default()
                            },
                        )
                        .await
                }
                Err(err) => ClaimDecision::from_error(&err, None),
            }
        }) {
            Ok(d) => d,
            Err(out) => return out,
        };
        if let Some(msg) = format_claim_failure(&probe, "lookup") {
            return CommandOutcome::err(1, msg);
        }
        if probe.claim.is_none() || probe.owner_node() != Some(node_id.as_str()) {
            let stdout = if args.json {
                Some(json_pretty(&json!({
                    "target": target,
                    "released": false,
                    "forced": false,
                    "node_id": node_id,
                    "claim": Value::Null,
                    "owner": probe.claim,
                })))
            } else {
                None
            };
            let stderr = match probe.claim.as_ref() {
                None => format!(
                    "error: no claim owned by this node ({node_id}) on {}; use --force to delete another owner's or an unverifiable row",
                    py_repr(&target)
                ),
                Some(row) => {
                    let owner = row
                        .get("owner_node")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("-");
                    format!(
                        "error: claim on {} is held by node {owner}, not this node ({node_id}); pass --force to release it anyway",
                        py_repr(&target)
                    )
                }
            };
            return CommandOutcome {
                exit_code: 1,
                stdout,
                stderr: Some(stderr),
            };
        }

        let run_workspace = if let Some(raw_run_dir) = probe.lock_run_dir.as_deref() {
            let run_ws = match workspace_from_run_dir(raw_run_dir) {
                Ok(ws) => ws,
                Err(why) => {
                    return CommandOutcome::err(
                        1,
                        format!(
                            "error: cannot verify that the run holding {} is dead ({why}); pass --force to release it anyway",
                            py_repr(&target)
                        ),
                    );
                }
            };
            if let Some(ws) = workspace.as_ref() {
                if &run_ws != ws {
                    return CommandOutcome::err(
                        1,
                        format!(
                            "error: the claim on {} was taken by a run in {}, not {}; release it from that workspace (--release {} --path) or pass --force",
                            py_repr(&target),
                            run_ws.display(),
                            ws.display(),
                            run_ws.display()
                        ),
                    );
                }
            }
            run_ws
        } else if let Some(ws) = workspace.clone() {
            ws
        } else {
            return CommandOutcome::err(
                1,
                format!(
                    "error: cannot verify that the run holding {} is dead (the claim records no run directory); pass --force to release it anyway",
                    py_repr(&target)
                ),
            );
        };

        match inspect_run_lock(&run_workspace) {
            RunLockVerdict::Live => {
                return CommandOutcome::err(
                    1,
                    format!(
                        "error: a run owner is still alive on the run lock of {}; refusing to release {} (pass --force to release it anyway)",
                        run_workspace.display(),
                        py_repr(&target)
                    ),
                );
            }
            RunLockVerdict::Invalid => {
                return CommandOutcome::err(
                    1,
                    format!(
                        "error: the run lock of {} is malformed, so liveness cannot be verified; refusing to release {} (pass --force to release it anyway)",
                        run_workspace.display(),
                        py_repr(&target)
                    ),
                );
            }
            RunLockVerdict::Absent | RunLockVerdict::Dead => {}
        }

        inspected_acquired_at = probe
            .claim
            .as_ref()
            .and_then(|c| c.get("acquired_at"))
            .and_then(Value::as_str)
            .map(String::from);
    }

    let target_rel = target.clone();
    let node_rel = node_id.clone();
    let force = args.force;
    let decision = match run_claim_async(|_env, client_res| async move {
        match client_res {
            Ok(client) => {
                client
                    .release_claim(
                        &target_rel,
                        None,
                        force,
                        &ClaimOptions {
                            node_id: Some(node_rel),
                            acquired_at: inspected_acquired_at,
                            ..ClaimOptions::default()
                        },
                    )
                    .await
            }
            Err(err) => ClaimDecision::from_error(&err, None),
        }
    }) {
        Ok(d) => d,
        Err(out) => return out,
    };

    if let Some(msg) = format_claim_failure(&decision, "release") {
        return CommandOutcome::err(1, msg);
    }

    let json_out = if args.json {
        Some(json_pretty(&json!({
            "target": target,
            "released": decision.granted,
            "forced": force,
            "node_id": node_id,
            "claim": decision.claim,
            "owner": decision.owner,
        })))
    } else {
        None
    };

    if decision.granted {
        if let Some(out) = json_out {
            return CommandOutcome::ok(out);
        }
        let claim = decision.claim.as_ref();
        let owner_node = claim
            .and_then(|c| c.get("owner_node"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        let conductor = claim
            .and_then(|c| c.get("owner_conductor"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        return CommandOutcome::ok(format!(
            "released claim on {} held by node {owner_node} (conductor {conductor})",
            py_repr(&target)
        ));
    }

    if decision.reason == ClaimReason::Held {
        let owner = decision.owner.as_ref();
        let owner_node = owner
            .and_then(|o| o.get("owner_node"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("-");
        let stderr = if owner_node == node_id {
            let acquired_at = owner
                .and_then(|o| o.get("acquired_at"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("-");
            format!(
                "error: the claim on {} was re-acquired since it was inspected (now acquired {acquired_at}); not released",
                py_repr(&target)
            )
        } else {
            format!(
                "error: claim on {} is held by node {owner_node}, not this node ({node_id}); pass --force to release it anyway",
                py_repr(&target)
            )
        };
        return CommandOutcome {
            exit_code: 1,
            stdout: json_out,
            stderr: Some(stderr),
        };
    }

    if let Some(out) = json_out {
        return CommandOutcome::ok(out);
    }
    CommandOutcome::ok(format!("no active claim on {}", py_repr(&target)))
}

fn run_sessions(args: &FleetSessionsArgs) -> CommandOutcome {
    if args.dashboard || args.revoke.is_some() || args.after.is_some() {
        return CommandOutcome::not_ported("fleet sessions --dashboard");
    }
    let include_all = args.all;
    let pages = match with_client(|client| async move { client.fetch_sessions(include_all).await })
    {
        Ok(p) => p,
        Err(out) => return out,
    };
    let unknown_note = if pages
        .first_page
        .get("nodes_unknown_error")
        .and_then(Value::as_bool)
        == Some(true)
    {
        Some("T3 sessions unknown: the hub could not read T3 observer health".to_string())
    } else {
        match pages.first_page.get("nodes_unknown") {
            Some(Value::Array(nodes)) if !nodes.is_empty() => {
                let names: Vec<String> = nodes
                    .iter()
                    .map(|n| safe_cell(n.as_str().unwrap_or("")))
                    .collect();
                Some(format!(
                    "T3 sessions unknown for: {} (observer not reporting; absent rows are not zero)",
                    names.join(", ")
                ))
            }
            _ => None,
        }
    };

    if args.json {
        return CommandOutcome {
            exit_code: 0,
            stdout: Some(json_pretty(&Value::Array(pages.rows))),
            stderr: unknown_note.map(|n| format!("warning: {n}")),
        };
    }

    let headers = [
        "NODE",
        "HARNESS",
        "SESSION",
        "REPO",
        "BRANCH",
        "DIRTY",
        "HEARTBEAT",
        "EXPIRES",
    ];
    let rows: Vec<Vec<String>> = pages
        .rows
        .iter()
        .map(|s| {
            let dirty_count = s
                .get("dirty_paths")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            let dirty_cell = if s.get("dirty_truncated").and_then(Value::as_bool) == Some(true) {
                format!("{dirty_count}+")
            } else {
                dirty_count.to_string()
            };
            vec![
                str_field(s, "node_id"),
                str_field(s, "harness"),
                str_field(s, "session_id"),
                str_field(s, "repo_identity"),
                str_field(s, "branch"),
                dirty_cell,
                str_field(s, "heartbeat_at"),
                str_field(s, "expires_at"),
            ]
        })
        .collect();
    let mut out = render_table(&headers, &rows, "(no active fleet sessions)");
    if let Some(note) = unknown_note {
        out.push('\n');
        out.push_str(&note);
    }
    CommandOutcome::ok(out)
}

fn run_nodes_list(args: &FleetNodesListArgs) -> CommandOutcome {
    let nodes = match with_client(|client| async move { client.fetch_nodes().await }) {
        Ok(n) => n,
        Err(out) => return out,
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({ "nodes": nodes })));
    }

    let headers = ["node", "label", "created", "status"];
    let rows: Vec<Vec<String>> = nodes
        .iter()
        .map(|node| {
            let revoked = node
                .get("revoked_at")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            let status = match revoked {
                Some(ts) => format!("revoked ({})", safe_cell(ts)),
                None => "active".to_string(),
            };
            vec![
                str_field(node, "node_id"),
                str_field(node, "label"),
                str_field(node, "created_at"),
                status,
            ]
        })
        .collect();
    CommandOutcome::ok(render_table(&headers, &rows, "(no enrolled fleet nodes)"))
}
