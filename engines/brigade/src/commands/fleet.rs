//! `brigade fleet` CLI wiring over `brigade-fleet-client`.
//!
//! Implemented subcommands: `status`, `claims` (list + `--acquire`,
//! `--heartbeat`, `--release`), `sessions` (interactive + `--dashboard`),
//! `enroll`, `nodes` (`list`, `add`, `revoke`), `preference` (`get`, `set`,
//! `pull`), and `flush` (durable event spool flush).
//! All other subcommands and unported flags stay on the explicit `NotPorted`
//! path (exit 3).

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_fleet_client::claims::{
    ClaimDecision, ClaimLabels, ClaimOptions, ClaimReason, DEFAULT_CLAIM_TTL_SECONDS,
    validate_opaque_label,
};
use brigade_fleet_client::home::{SettingsRequest, load_fleet_settings};
use brigade_fleet_client::node::{node_id_is_claimable, resolve_node_id};
use brigade_fleet_client::reads::events_batch_is_poison;
use brigade_fleet_client::transport::{HubRequest, Transport, join, query};
use brigade_fleet_client::{Env, FleetClient, FleetError, JsonObject};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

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
    /// Print a five-minute read-only dashboard enrollment URL (admin only).
    Enroll(FleetEnrollArgs),
    /// Inspect and manage enrolled fleet hub nodes.
    Nodes(FleetNodesArgs),
    /// Read, update, or cache fleet run preferences.
    Preference(FleetPreferenceArgs),
    /// Flush locally spooled fleet events to the hub.
    Flush,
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
    /// List read-only browser sessions (admin only).
    #[arg(long)]
    pub dashboard: bool,
    /// Revoke one browser session, requires --dashboard.
    #[arg(long, value_name = "SESSION_ID")]
    pub revoke: Option<String>,
    /// Dashboard page cursor, requires --dashboard.
    #[arg(long, value_name = "SESSION_ID")]
    pub after: Option<String>,
}

#[derive(Debug, Args)]
pub struct FleetEnrollArgs {
    /// Device label, at most 64 characters.
    #[arg(long)]
    pub label: Option<String>,
    /// Browser-facing HTTPS origin or loopback HTTP origin.
    #[arg(long)]
    pub base_url: Option<String>,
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
    /// Enroll a node and print its one-time token (admin only).
    Add(FleetNodesAddArgs),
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

#[derive(Debug, Args)]
pub struct FleetNodesAddArgs {
    /// The node identity (`brigade node --machine` on that machine prints it).
    pub node_id: String,
    /// Free-text label, e.g. the hostname.
    #[arg(long)]
    pub label: Option<String>,
    /// Emit JSON (includes the token) instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FleetPreferenceArgs {
    #[command(subcommand)]
    pub command: FleetPreferenceCommand,
}

#[derive(Debug, Subcommand)]
pub enum FleetPreferenceCommand {
    /// Read the fleet run preference (falls back to local cache if hub is unreachable).
    Get(FleetPreferenceGetArgs),
    /// Update the fleet run preference on the hub and refresh local cache.
    Set(FleetPreferenceSetArgs),
    /// Refresh the local run preference cache from the hub without failing a run.
    Pull(FleetPreferencePullArgs),
    /// Unported `fleet preference` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct FleetPreferenceGetArgs {
    /// Emit JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FleetPreferenceSetArgs {
    /// Default implementation seat name.
    #[arg(long = "impl")]
    pub impl_: Option<String>,
    /// Default review seat name.
    #[arg(long)]
    pub review: Option<String>,
    /// Default orchestrator seat name.
    #[arg(long)]
    pub orchestrator: Option<String>,
    /// Deprecated alias for --orchestrator.
    #[arg(long)]
    pub chef: Option<String>,
    /// Default research seat name.
    #[arg(long)]
    pub research: Option<String>,
    /// Default security seat name.
    #[arg(long)]
    pub security: Option<String>,
    /// Default scout seat name.
    #[arg(long)]
    pub scout: Option<String>,
    /// Short run preference notes (max 240 chars).
    #[arg(long)]
    pub notes: Option<String>,
    /// Emit JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FleetPreferencePullArgs {
    /// Emit JSON instead of text.
    #[arg(long)]
    pub json: bool,
}

pub fn dispatch(args: &FleetArgs) -> CommandOutcome {
    match &args.command {
        FleetCommand::Status(a) => run_status(a),
        FleetCommand::Claims(a) => run_claims(a),
        FleetCommand::Sessions(a) => run_sessions(a),
        FleetCommand::Enroll(a) => run_enroll(a),
        FleetCommand::Nodes(a) => match &a.command {
            FleetNodesCommand::List(list_args) => run_nodes_list(list_args),
            FleetNodesCommand::Add(add_args) => run_nodes_add(add_args),
            FleetNodesCommand::Unported(rest) => not_ported_subcommand("fleet nodes", rest),
        },
        FleetCommand::Preference(a) => match &a.command {
            FleetPreferenceCommand::Get(get_args) => run_preference_get(get_args),
            FleetPreferenceCommand::Set(set_args) => run_preference_set(set_args),
            FleetPreferenceCommand::Pull(pull_args) => run_preference_pull(pull_args),
            FleetPreferenceCommand::Unported(rest) => {
                not_ported_subcommand("fleet preference", rest)
            }
        },
        FleetCommand::Flush => run_flush(),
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
    if (args.revoke.is_some() || args.after.is_some()) && !args.dashboard {
        return CommandOutcome::err(
            2,
            "error: --revoke and --after require --dashboard for browser sessions",
        );
    }
    if args.dashboard {
        return run_dashboard_sessions(args);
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

// ---------------------------------------------------------------------------
// fleet nodes add / revoke
// ---------------------------------------------------------------------------

fn run_nodes_add(args: &FleetNodesAddArgs) -> CommandOutcome {
    let node_id = args.node_id.clone();
    let label = args.label.clone();
    let payload = match with_client(|client| async move {
        client.add_node(&node_id, label.as_deref()).await
    }) {
        Ok(p) => p,
        Err(out) => return out,
    };

    if args.json {
        return CommandOutcome::ok(json_pretty(&Value::Object(payload)));
    }

    let node = payload.get("node").and_then(Value::as_object);
    let enrolled_id = node
        .and_then(|n| n.get("node_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&args.node_id);
    let enrolled_label = node
        .and_then(|n| n.get("label"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let token = payload.get("token").and_then(Value::as_str).unwrap_or("");
    let out = format!(
        "enrolled node {} (label {})\nnode token (shown once; the hub keeps only its hash — store it as that machine's node_token_file):\n{}",
        safe_cell(enrolled_id),
        safe_cell(enrolled_label),
        token
    );
    CommandOutcome::ok(out)
}

// ---------------------------------------------------------------------------
// fleet enroll & fleet sessions --dashboard
// ---------------------------------------------------------------------------

const DASHBOARD_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DASHBOARD_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_DASHBOARD_LABEL_CHARS: usize = 64;

fn is_valid_dashboard_id(value: &str) -> bool {
    let len = value.len();
    (8..=128).contains(&len)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn validate_dashboard_origin(raw: &str, label: &str) -> Result<String, String> {
    if raw.is_empty()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains('\\')
    {
        return Err(format!("{label} must be an HTTPS or loopback HTTP origin"));
    }
    let trimmed = raw.trim_end_matches('/');
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("{label} must include an http:// or https:// scheme"))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "https" && scheme_lower != "http" {
        return Err(format!("{label} must use https:// or loopback http://"));
    }
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
    {
        return Err(format!(
            "{label} must be a bare origin without path, query, fragment, or userinfo"
        ));
    }
    let host = extract_host_from_authority(rest)
        .ok_or_else(|| format!("{label} has an invalid host/port"))?;
    if scheme_lower == "http" && !is_loopback_host(&host) {
        return Err(format!(
            "{label} uses plaintext http:// for non-loopback host '{host}'; use https://"
        ));
    }
    Ok(format!("{scheme_lower}://{rest}"))
}

fn extract_host_from_authority(authority: &str) -> Option<String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            let port: u16 = port_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        Some(ipv6.to_ascii_lowercase())
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(host.to_ascii_lowercase())
    } else {
        Some(authority.to_ascii_lowercase())
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host == "::1" {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn parse_loopback_authority(origin: &str) -> Result<(String, String), String> {
    let authority = origin
        .strip_prefix("http://")
        .ok_or_else(|| "expected http:// origin".to_string())?;
    let host_header = authority.to_string();
    let connect_addr = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    Ok((connect_addr, host_header))
}

fn validate_dashboard_label(label: Option<&str>) -> Result<Option<String>, String> {
    let Some(raw) = label else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_DASHBOARD_LABEL_CHARS {
        return Err(format!(
            "label must be at most {MAX_DASHBOARD_LABEL_CHARS} characters"
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err("label must not contain control characters".to_string());
    }
    Ok(Some(trimmed.to_string()))
}

fn load_dashboard_config() -> Result<(String, brigade_fleet_client::Secret), String> {
    let env = Env::from_process();
    let settings =
        load_fleet_settings(&env, SettingsRequest::default()).map_err(|e| e.to_string())?;
    if settings.hub_url.is_empty() {
        return Err("no fleet hub URL configured".to_string());
    }
    let hub = validate_dashboard_origin(&settings.hub_url, "fleet hub URL")?;
    if settings.admin_token.is_empty() {
        return Err("no fleet admin token configured".to_string());
    }
    if settings.admin_token.expose().chars().any(char::is_control) {
        return Err("fleet admin token contains control characters".to_string());
    }
    Ok((hub, settings.admin_token))
}

fn run_enroll(args: &FleetEnrollArgs) -> CommandOutcome {
    let (hub, admin_token) = match load_dashboard_config() {
        Ok(cfg) => cfg,
        Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
    };
    let base_url = match args.base_url.as_deref() {
        Some(raw) => match validate_dashboard_origin(raw, "--base-url") {
            Ok(v) => v,
            Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
        },
        None => hub.clone(),
    };
    let label = match validate_dashboard_label(args.label.as_deref()) {
        Ok(v) => v,
        Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
    };

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => return CommandOutcome::err(1, format!("error: runtime init failed: {err}")),
    };

    let url = join(&hub, "/dashboard/enrollment");
    let body = match label {
        Some(l) => json!({ "label": l }),
        None => json!({}),
    };

    let resp = rt.block_on(async move {
        let transport = Transport::new();
        let req = HubRequest::post(url, &admin_token, DASHBOARD_TIMEOUT)
            .json(&body)?
            .limit(MAX_DASHBOARD_RESPONSE_BYTES);
        transport.send(req).await
    });

    let resp = match resp {
        Ok(r) => r,
        Err(err) => return CommandOutcome::err(1, format!("error: {err}")),
    };
    if !resp.is_success() {
        return CommandOutcome::err(
            1,
            format!("error: {}", extract_hub_error_text(&resp.body, resp.status)),
        );
    }
    let payload = match resp.json() {
        Some(Value::Object(obj)) => obj,
        _ => return CommandOutcome::err(1, "error: fleet hub returned invalid enrollment JSON"),
    };
    let Some(code) = payload.get("code").and_then(Value::as_str) else {
        return CommandOutcome::err(1, "error: fleet hub enrollment response missing code");
    };
    if !is_valid_dashboard_id(code) {
        return CommandOutcome::err(1, "error: fleet hub returned an invalid enrollment code");
    }
    CommandOutcome::ok(format!("{base_url}/enroll?code={code}"))
}

fn extract_hub_error_text(body: &[u8], status: u16) -> String {
    if let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(body) {
        if let Some(err) = obj.get("error").and_then(Value::as_str) {
            if !err.is_empty() {
                return format!("hub returned HTTP {status}: {}", safe_cell(err));
            }
        }
    }
    format!("hub returned HTTP {status}")
}

/// Bounded HTTP/1.1 request over loopback TCP for dashboard endpoints not yet
/// exposed on `brigade_fleet_client::transport::HubRequest`.
fn loopback_http_request(
    origin: &str,
    method: &str,
    path_and_query: &str,
    token: &str,
    body: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    let (connect_addr, host_header) = parse_loopback_authority(origin)?;
    let deadline = Instant::now() + timeout;
    let addr = connect_addr
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve fleet hub address: {e}"))?
        .next()
        .ok_or_else(|| "could not resolve fleet hub address".to_string())?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| format!("could not connect to fleet hub: {e}"))?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(format!("fleet hub request exceeded {}s", timeout.as_secs()));
    }
    let _ = stream.set_write_timeout(Some(remaining));
    let _ = stream.set_read_timeout(Some(remaining));
    let mut req = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nConnection: close\r\n"
    );
    if let Some(payload) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed to send request to fleet hub: {e}"))?;
    if let Some(payload) = body {
        stream
            .write_all(payload)
            .map_err(|e| format!("failed to send request body to fleet hub: {e}"))?;
    }
    let _ = stream.shutdown(Shutdown::Write);

    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(64 * 1024);
    let mut chunk = [0u8; 8192];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(format!("fleet hub request exceeded {}s", timeout.as_secs()));
        }
        let _ = stream.set_read_timeout(Some(rem));
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("failed reading response from fleet hub: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > cap {
            return Err("fleet hub response exceeded size limit".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    parse_http_response(&buf, max_bytes)
}

fn parse_http_response(raw: &[u8], max_body_bytes: usize) -> Result<(u16, Vec<u8>), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from fleet hub".to_string())?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| "non-UTF-8 HTTP headers from fleet hub".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing HTTP status line from fleet hub".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid HTTP status code from fleet hub".to_string())?;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }
    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body, max_body_bytes)?
    } else {
        if raw_body.len() > max_body_bytes {
            return Err("fleet hub response body exceeded size limit".to_string());
        }
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut idx = 0;
    loop {
        let rel_crlf = raw[idx..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "malformed chunked HTTP response".to_string())?;
        let size_line = std::str::from_utf8(&raw[idx..idx + rel_crlf])
            .map_err(|_| "invalid chunk size encoding".to_string())?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| "invalid chunk size hex".to_string())?;
        idx += rel_crlf + 2;
        if size == 0 {
            break;
        }
        if idx.saturating_add(size).saturating_add(2) > raw.len() {
            return Err("truncated chunked HTTP response".to_string());
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err("fleet hub response body exceeded size limit".to_string());
        }
        out.extend_from_slice(&raw[idx..idx + size]);
        idx += size;
        if &raw[idx..idx + 2] != b"\r\n" {
            return Err("missing CRLF after HTTP chunk".to_string());
        }
        idx += 2;
    }
    Ok(out)
}

fn run_dashboard_sessions(args: &FleetSessionsArgs) -> CommandOutcome {
    if args.revoke.is_some() && (args.all || args.after.is_some()) {
        return CommandOutcome::err(
            2,
            "error: browser session revocation cannot combine --all or --after",
        );
    }
    let (hub, admin_token) = match load_dashboard_config() {
        Ok(cfg) => cfg,
        Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
    };
    if let Some(revoke_id) = args.revoke.as_deref() {
        if !is_valid_dashboard_id(revoke_id) {
            return CommandOutcome::err(1, "error: invalid dashboard session ID");
        }
    }
    if let Some(after_id) = args.after.as_deref() {
        if !is_valid_dashboard_id(after_id) {
            return CommandOutcome::err(1, "error: invalid dashboard pagination cursor");
        }
    }
    if hub.starts_with("https://") {
        return CommandOutcome::not_ported(
            "fleet sessions --dashboard (HTTPS hub requires GET/DELETE on brigade-fleet-client)",
        );
    }

    if let Some(revoke_id) = args.revoke.as_deref() {
        let req_body = serde_json::to_vec(&json!({
            "action": "revoke",
            "session_id": revoke_id,
        }))
        .map_err(|e| format!("error: failed to serialize revoke request: {e}"));
        let req_body = match req_body {
            Ok(b) => b,
            Err(msg) => return CommandOutcome::err(1, msg),
        };
        let res = loopback_http_request(
            &hub,
            "POST",
            "/dashboard/sessions",
            admin_token.expose(),
            Some(&req_body),
            DASHBOARD_TIMEOUT,
            MAX_DASHBOARD_RESPONSE_BYTES,
        );
        let (status, body) = match res {
            Ok(pair) => pair,
            Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
        };
        if !(200..300).contains(&status) {
            return CommandOutcome::err(
                1,
                format!("error: {}", extract_hub_error_text(&body, status)),
            );
        }
        let payload: Map<String, Value> = match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Object(obj)) => obj,
            _ => {
                return CommandOutcome::err(
                    1,
                    "error: fleet hub returned invalid dashboard revocation JSON",
                );
            }
        };
        if payload.len() != 2
            || payload.get("revoked") != Some(&Value::Bool(true))
            || payload.get("session_id").and_then(Value::as_str) != Some(revoke_id)
        {
            return CommandOutcome::err(
                1,
                "error: fleet hub returned invalid dashboard revocation response",
            );
        }
        let mut normalized = Map::new();
        normalized.insert(
            "session_id".to_string(),
            Value::String(revoke_id.to_string()),
        );
        normalized.insert("revoked".to_string(), Value::Bool(true));
        if args.json {
            return CommandOutcome::ok(json_pretty(&Value::Object(normalized)));
        }
        return CommandOutcome::ok(format!("revoked browser session {}", safe_cell(revoke_id)));
    }

    let mut params: Vec<(&str, &str)> = Vec::new();
    if args.all {
        params.push(("all", "1"));
    }
    if let Some(after_id) = args.after.as_deref() {
        params.push(("after", after_id));
    }
    let path = if params.is_empty() {
        "/dashboard/sessions".to_string()
    } else {
        format!("/dashboard/sessions?{}", query(&params))
    };

    let res = loopback_http_request(
        &hub,
        "GET",
        &path,
        admin_token.expose(),
        None,
        DASHBOARD_TIMEOUT,
        MAX_DASHBOARD_RESPONSE_BYTES,
    );
    let (status, body) = match res {
        Ok(pair) => pair,
        Err(msg) => return CommandOutcome::err(1, format!("error: {msg}")),
    };
    if !(200..300).contains(&status) {
        return CommandOutcome::err(
            1,
            format!("error: {}", extract_hub_error_text(&body, status)),
        );
    }
    let payload: Map<String, Value> = match serde_json::from_slice::<Value>(&body) {
        Ok(Value::Object(obj)) => obj,
        _ => {
            return CommandOutcome::err(
                1,
                "error: fleet hub returned invalid dashboard sessions JSON",
            );
        }
    };
    let Some(raw_sessions) = payload.get("sessions").and_then(Value::as_array) else {
        return CommandOutcome::err(
            1,
            "error: fleet hub dashboard response missing sessions list",
        );
    };
    let next_after = match payload.get("next_after") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if is_valid_dashboard_id(s) => Some(s.clone()),
        _ => {
            return CommandOutcome::err(1, "error: fleet hub returned invalid next_after cursor");
        }
    };

    let mut normalized_sessions = Vec::with_capacity(raw_sessions.len());
    for entry in raw_sessions {
        let Some(obj) = entry.as_object() else {
            return CommandOutcome::err(1, "error: dashboard session entry must be an object");
        };
        let Some(session_id) = obj
            .get("session_id")
            .and_then(Value::as_str)
            .filter(|s| is_valid_dashboard_id(s))
        else {
            return CommandOutcome::err(
                1,
                "error: dashboard session entry missing valid session_id",
            );
        };
        let Some(scope) = obj
            .get("scope")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return CommandOutcome::err(1, "error: dashboard session entry missing scope");
        };
        let Some(created_at) = obj
            .get("created_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return CommandOutcome::err(1, "error: dashboard session entry missing created_at");
        };
        let Some(expires_at) = obj
            .get("expires_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return CommandOutcome::err(1, "error: dashboard session entry missing expires_at");
        };
        let label = match obj.get("label") {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(s)) => Value::String(s.clone()),
            _ => return CommandOutcome::err(1, "error: dashboard session label must be a string"),
        };
        let revoked_at = match obj.get("revoked_at") {
            None | Some(Value::Null) => Value::Null,
            Some(Value::String(s)) => Value::String(s.clone()),
            _ => {
                return CommandOutcome::err(
                    1,
                    "error: dashboard session revoked_at must be a string",
                );
            }
        };
        let mut s_map = Map::new();
        s_map.insert(
            "session_id".to_string(),
            Value::String(session_id.to_string()),
        );
        s_map.insert("label".to_string(), label);
        s_map.insert("scope".to_string(), Value::String(scope.to_string()));
        s_map.insert(
            "created_at".to_string(),
            Value::String(created_at.to_string()),
        );
        s_map.insert(
            "expires_at".to_string(),
            Value::String(expires_at.to_string()),
        );
        s_map.insert("revoked_at".to_string(), revoked_at);
        normalized_sessions.push(Value::Object(s_map));
    }

    let result_obj = json!({
        "sessions": normalized_sessions,
        "next_after": next_after,
    });

    if args.json {
        return CommandOutcome::ok(json_pretty(&result_obj));
    }

    let mut lines = Vec::new();
    for entry in result_obj["sessions"].as_array().into_iter().flatten() {
        let sid = safe_cell(entry["session_id"].as_str().unwrap_or("-"));
        let label = entry["label"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map_or_else(|| "-".to_string(), safe_cell);
        let scope = safe_cell(entry["scope"].as_str().unwrap_or("-"));
        let expires = safe_cell(entry["expires_at"].as_str().unwrap_or("-"));
        let revoked = entry["revoked_at"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map_or_else(|| "-".to_string(), safe_cell);
        lines.push(format!(
            "{sid}  {label}  {scope}  expires {expires}  revoked {revoked}"
        ));
    }
    if lines.is_empty() {
        lines.push("(no dashboard sessions)".to_string());
    }
    if let Some(cursor) = next_after {
        let all_flag = if args.all { " --all" } else { "" };
        lines.push(format!(
            "next page: brigade fleet sessions --dashboard{all_flag} --after {}",
            safe_cell(&cursor)
        ));
    }
    CommandOutcome::ok(lines.join("\n"))
}

// ---------------------------------------------------------------------------
// fleet preference get / set / pull
// ---------------------------------------------------------------------------

const PREF_ALLOWED_FIELDS: &[&str] = &[
    "impl",
    "review",
    "orchestrator",
    "research",
    "security",
    "scout",
    "notes",
];
const PREF_SCHEMA: &str = "brigade.run_preference.v1";
const PREF_MAX_NOTES_CHARS: usize = 240;

fn is_forbidden_pref_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "api-key",
        "apikey",
        "credential",
        "env",
        "path",
        "home",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_forbidden_pref_value(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    [
        "keepass://",
        "/home/",
        "/users/",
        "/run/user/",
        "private key",
        "cursor_api_key",
        "brigade_fleet_",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_valid_seat_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
}

fn parse_and_validate_preference(raw: &JsonObject) -> Result<Map<String, Value>, String> {
    let mut input = raw.clone();
    if let Some(legacy) = input.remove("chef") {
        if !input.contains_key("orchestrator") {
            input.insert("orchestrator".to_string(), legacy);
        }
    }
    for key in input.keys() {
        if is_forbidden_pref_key(key) {
            return Err("preference must not carry secret or path fields".to_string());
        }
        if !PREF_ALLOWED_FIELDS.contains(&key.as_str()) {
            return Err(format!("unknown preference field: {key}"));
        }
    }
    let mut out = Map::new();
    for &field in PREF_ALLOWED_FIELDS {
        match input.get(field) {
            None | Some(Value::Null) => {
                out.insert(field.to_string(), Value::Null);
            }
            Some(Value::String(s)) if s.is_empty() => {
                out.insert(field.to_string(), Value::Null);
            }
            Some(Value::String(s)) => {
                if s.chars().any(char::is_control) {
                    return Err(format!(
                        "preference field '{field}' must not contain control characters"
                    ));
                }
                if is_forbidden_pref_value(s) {
                    return Err(format!(
                        "preference field '{field}' contains forbidden secret or path material"
                    ));
                }
                if field == "notes" {
                    if s.chars().count() > PREF_MAX_NOTES_CHARS {
                        return Err(format!(
                            "preference notes must be at most {PREF_MAX_NOTES_CHARS} characters"
                        ));
                    }
                } else if !is_valid_seat_name(s) {
                    return Err(format!("invalid seat name for '{field}': {s}"));
                }
                out.insert(field.to_string(), Value::String(s.clone()));
            }
            _ => {
                return Err(format!("preference field '{field}' must be a string"));
            }
        }
    }
    Ok(out)
}

fn preference_compact_payload(full: &Map<String, Value>) -> JsonObject {
    let mut out = JsonObject::new();
    for &field in PREF_ALLOWED_FIELDS {
        if let Some(Value::String(s)) = full.get(field) {
            if !s.is_empty() {
                out.insert(field.to_string(), Value::String(s.clone()));
            }
        }
    }
    out
}

fn preference_cache_path(env: &Env) -> Option<PathBuf> {
    env.absolute_brigade_home()
        .map(|h| h.join("run-preference.toml"))
}

fn load_cached_preference(env: &Env) -> Map<String, Value> {
    let empty = || {
        let mut m = Map::new();
        for &f in PREF_ALLOWED_FIELDS {
            m.insert(f.to_string(), Value::Null);
        }
        m
    };
    let Some(path) = preference_cache_path(env) else {
        return empty();
    };
    if fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return empty();
    }
    let Ok(content) = fs::read_to_string(&path) else {
        return empty();
    };
    let Ok(doc) = content.parse::<toml::Table>() else {
        return empty();
    };
    let mut raw = JsonObject::new();
    let table = doc
        .get("preference")
        .and_then(toml::Value::as_table)
        .unwrap_or(&doc);
    for &field in PREF_ALLOWED_FIELDS {
        if let Some(s) = table.get(field).and_then(toml::Value::as_str) {
            raw.insert(field.to_string(), Value::String(s.to_string()));
        }
    }
    parse_and_validate_preference(&raw).unwrap_or_else(|_| empty())
}

fn write_cached_preference(env: &Env, full: &Map<String, Value>) {
    let Some(path) = preference_cache_path(env) else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::symlink_metadata(parent)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return;
    }
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    if fs::symlink_metadata(&path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return;
    }
    let mut lines = vec![
        format!("schema = \"{PREF_SCHEMA}\""),
        String::new(),
        "[preference]".to_string(),
    ];
    for &field in PREF_ALLOWED_FIELDS {
        if let Some(Value::String(s)) = full.get(field) {
            let encoded = toml::Value::String(s.clone()).to_string();
            lines.push(format!("{field} = {encoded}"));
        }
    }
    lines.push(String::new());
    let body = lines.join("\n");
    let _ = write_file_atomic_private(&path, body.as_bytes());
}

fn render_preference_text(payload: &Map<String, Value>, source: &str) -> String {
    let mut lines = vec![format!("run preference ({source})")];
    for &key in PREF_ALLOWED_FIELDS {
        let val = payload
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map_or_else(|| "-".to_string(), safe_cell);
        lines.push(format!("  {key}: {val}"));
    }
    lines.join("\n")
}

fn run_preference_get(args: &FleetPreferenceGetArgs) -> CommandOutcome {
    let env = Env::from_process();
    let (payload, source) =
        match with_client(|client| async move { client.fetch_run_preference().await })
            .ok()
            .and_then(|raw| parse_and_validate_preference(&raw).ok())
        {
            Some(parsed) => {
                write_cached_preference(&env, &parsed);
                (parsed, "hub")
            }
            None => (load_cached_preference(&env), "cached"),
        };
    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({
            "preference": Value::Object(payload),
            "source": source,
        })));
    }
    CommandOutcome::ok(render_preference_text(&payload, source))
}

fn run_preference_set(args: &FleetPreferenceSetArgs) -> CommandOutcome {
    let mut raw = JsonObject::new();
    let mut deprecation_note: Option<String> = None;
    if let Some(v) = &args.impl_ {
        raw.insert("impl".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.review {
        raw.insert("review".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.orchestrator {
        raw.insert("orchestrator".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.chef {
        deprecation_note = Some("warning: --chef is deprecated; use --orchestrator".to_string());
        if !raw.contains_key("orchestrator") {
            raw.insert("orchestrator".to_string(), Value::String(v.clone()));
        }
    }
    if let Some(v) = &args.research {
        raw.insert("research".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.security {
        raw.insert("security".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.scout {
        raw.insert("scout".to_string(), Value::String(v.clone()));
    }
    if let Some(v) = &args.notes {
        raw.insert("notes".to_string(), Value::String(v.clone()));
    }
    if raw.is_empty() {
        let flags = PREF_ALLOWED_FIELDS
            .iter()
            .map(|f| format!("--{f}"))
            .collect::<Vec<_>>()
            .join(", ");
        return CommandOutcome::err(2, format!("error: set at least one of {flags}"));
    }

    let parsed = match parse_and_validate_preference(&raw) {
        Ok(p) => p,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let to_put = preference_compact_payload(&parsed);
    let stored = match with_client(|client| async move { client.put_run_preference(&to_put).await })
    {
        Ok(s) => s,
        Err(out) => return out,
    };
    let normalized = match parse_and_validate_preference(&stored) {
        Ok(p) => p,
        Err(msg) => return CommandOutcome::err(2, format!("error: {msg}")),
    };
    let env = Env::from_process();
    write_cached_preference(&env, &normalized);
    let out = if args.json {
        json_pretty(&json!({
            "preference": Value::Object(normalized),
            "source": "hub",
        }))
    } else {
        render_preference_text(&normalized, "hub")
    };
    CommandOutcome {
        exit_code: 0,
        stdout: Some(out),
        stderr: deprecation_note,
    }
}

fn run_preference_pull(args: &FleetPreferencePullArgs) -> CommandOutcome {
    let env = Env::from_process();
    let payload = match with_client(|client| async move { client.fetch_run_preference().await })
        .ok()
        .and_then(|raw| parse_and_validate_preference(&raw).ok())
    {
        Some(parsed) => {
            write_cached_preference(&env, &parsed);
            parsed
        }
        None => load_cached_preference(&env),
    };
    if args.json {
        return CommandOutcome::ok(json_pretty(&json!({
            "preference": Value::Object(payload),
            "source": "cached",
        })));
    }
    CommandOutcome::ok(render_preference_text(&payload, "cached"))
}

// ---------------------------------------------------------------------------
// fleet flush (durable event spool flush with bisection & dead-letter)
// ---------------------------------------------------------------------------

const FLUSH_BATCH_SIZE: usize = 100;
const WHOLE_BATCH_REJECT_BUDGET: usize = 4;
const DEAD_LETTER_MAX_RECORDS: usize = 200;
const DEAD_LETTER_MAX_EVENT_BYTES: usize = 16 * 1024;

struct SpoolLockGuard {
    path: PathBuf,
}

impl Drop for SpoolLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_spool_lock(spool: &Path) -> Result<SpoolLockGuard, String> {
    let lock_path = PathBuf::from(format!("{}.lock", spool.display()));
    if fs::symlink_metadata(&lock_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("refusing symlinked fleet spool lock".to_string());
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    for attempt in 0..5 {
        match opts.open(&lock_path) {
            Ok(mut f) => {
                let _ = writeln!(f, "pid={}", std::process::id());
                return Ok(SpoolLockGuard { path: lock_path });
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 4 => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(format!("could not acquire fleet spool lock: {e}"));
            }
        }
    }
    Err("could not acquire fleet spool lock".to_string())
}

fn sanitize_spool_node_id(node_id: &str) -> String {
    let cleaned: String = node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "unknown".to_string()
    } else {
        cleaned
    }
}

fn write_file_atomic_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "cannot resolve parent directory".to_string())?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = parent.join(format!(".{name}.tmp.{}.{nonce}", std::process::id()));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("failed to create temp file: {e}"))?;
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp file: {e}"));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed replacing {}: {e}", path.display()));
    }
    Ok(())
}

fn append_dead_letter_records(spool: &Path, rejected: &[(String, String)]) -> Result<(), String> {
    if rejected.is_empty() {
        return Ok(());
    }
    let dl_path = PathBuf::from(format!("{}.rejected.jsonl", spool.display()));
    if fs::symlink_metadata(&dl_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("refusing symlinked dead-letter spool".to_string());
    }
    let mut existing: Vec<String> = if dl_path.exists() {
        fs::read_to_string(&dl_path)
            .map_err(|e| format!("failed reading dead-letter spool: {e}"))?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToString::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let mut seen: HashSet<String> = HashSet::new();
    for line in &existing {
        if let Ok(val) = serde_json::from_str::<Value>(line) {
            if let Some(fp) = val.get("fingerprint").and_then(Value::as_str) {
                seen.insert(fp.to_string());
            }
        }
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for (event_line, reason) in rejected {
        let truncated = if event_line.len() > DEAD_LETTER_MAX_EVENT_BYTES {
            let mut end = DEAD_LETTER_MAX_EVENT_BYTES;
            while !event_line.is_char_boundary(end) {
                end -= 1;
            }
            event_line[..end].to_string()
        } else {
            event_line.clone()
        };
        let fp = format!("{reason}:{truncated}");
        if seen.contains(&fp) {
            continue;
        }
        seen.insert(fp.clone());
        let record = json!({
            "ts": ts,
            "reason": safe_cell(reason),
            "event": truncated,
            "fingerprint": fp,
        });
        if let Ok(encoded) = serde_json::to_string(&record) {
            existing.push(encoded);
        }
    }
    if existing.len() > DEAD_LETTER_MAX_RECORDS {
        let drop_count = existing.len() - DEAD_LETTER_MAX_RECORDS;
        existing.drain(0..drop_count);
    }
    let mut out = existing.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    write_file_atomic_private(&dl_path, out.as_bytes())
}

fn write_stuck_marker(spool: &Path, reason: &str) {
    let stuck_path = PathBuf::from(format!("{}.stuck.jsonl", spool.display()));
    if fs::symlink_metadata(&stuck_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return;
    }
    let record = json!({
        "reason": safe_cell(reason),
        "ts": SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    });
    if let Ok(mut line) = serde_json::to_string(&record) {
        line.push('\n');
        let _ = write_file_atomic_private(&stuck_path, line.as_bytes());
    }
}

fn clear_stuck_marker(spool: &Path) {
    let stuck_path = PathBuf::from(format!("{}.stuck.jsonl", spool.display()));
    let _ = fs::remove_file(&stuck_path);
}

#[derive(Debug)]
enum BatchOutcome {
    Accepted(usize),
    Poison(String),
    Transient(String),
}

async fn send_event_batch(client: &FleetClient, events: &[Value]) -> BatchOutcome {
    let body = Value::Array(events.to_vec());
    match client.post_events(&body).await {
        Ok(()) => BatchOutcome::Accepted(events.len()),
        Err(err) => {
            if events_batch_is_poison(&err) {
                BatchOutcome::Poison(err.to_string())
            } else {
                BatchOutcome::Transient(err.to_string())
            }
        }
    }
}

async fn flush_event_spool_async(client: &FleetClient, spool: &Path) -> Result<usize, String> {
    if !spool.exists() {
        return Ok(0);
    }
    if fs::symlink_metadata(spool)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err("refusing symlinked fleet event spool".to_string());
    }
    let _lock = acquire_spool_lock(spool)?;
    let raw =
        fs::read_to_string(spool).map_err(|e| format!("failed reading fleet event spool: {e}"))?;
    let lines: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    if lines.is_empty() {
        clear_stuck_marker(spool);
        return Ok(0);
    }

    let mut parsed_records: Vec<(String, Value)> = Vec::with_capacity(lines.len());
    let mut corrupt_lines: Vec<(String, String)> = Vec::new();
    for line in &lines {
        match serde_json::from_str::<Value>(line) {
            Ok(v @ Value::Object(_)) => parsed_records.push((line.clone(), v)),
            _ => corrupt_lines.push((line.clone(), "malformed JSON event record".to_string())),
        }
    }

    let mut flushed = 0usize;
    let mut hub_proven_healthy = false;
    let mut pending_rejected: Vec<(String, String)> = Vec::new();
    let mut confirmed_rejected: Vec<(String, String)> = corrupt_lines;
    let mut remaining_lines: Vec<String> = Vec::new();
    let mut transient_err: Option<String> = None;

    let mut idx = 0usize;
    while idx < parsed_records.len() {
        let end = (idx + FLUSH_BATCH_SIZE).min(parsed_records.len());
        let batch_slice = &parsed_records[idx..end];
        let values: Vec<Value> = batch_slice.iter().map(|(_, v)| v.clone()).collect();
        match send_event_batch(client, &values).await {
            BatchOutcome::Accepted(n) => {
                flushed += n;
                if !hub_proven_healthy {
                    hub_proven_healthy = true;
                    confirmed_rejected.append(&mut pending_rejected);
                }
                idx = end;
            }
            BatchOutcome::Transient(msg) => {
                for (line, _) in &parsed_records[idx..] {
                    remaining_lines.push(line.clone());
                }
                transient_err = Some(msg);
                break;
            }
            BatchOutcome::Poison(first_reason) => {
                // Left-first bisection to isolate poison events while preserving order.
                let mut stack: Vec<(usize, usize)> = vec![(idx, end)];
                let mut whole_rejects = 0usize;
                let mut aborted = false;
                while let Some((lo, hi)) = stack.pop() {
                    if lo >= hi {
                        continue;
                    }
                    if hi - lo == 1 {
                        let (ref raw_line, ref val) = parsed_records[lo];
                        match send_event_batch(client, std::slice::from_ref(val)).await {
                            BatchOutcome::Accepted(n) => {
                                flushed += n;
                                if !hub_proven_healthy {
                                    hub_proven_healthy = true;
                                    confirmed_rejected.append(&mut pending_rejected);
                                }
                            }
                            BatchOutcome::Poison(reason) => {
                                whole_rejects += 1;
                                if hub_proven_healthy {
                                    confirmed_rejected.push((raw_line.clone(), reason));
                                } else {
                                    pending_rejected.push((raw_line.clone(), reason));
                                    if whole_rejects >= WHOLE_BATCH_REJECT_BUDGET {
                                        // Hub rejected everything without proving it accepts valid events.
                                        write_stuck_marker(spool, &first_reason);
                                        return Err(format!(
                                            "fleet hub rejected {whole_rejects} consecutive events without accepting any; spool preserved ({first_reason})"
                                        ));
                                    }
                                }
                            }
                            BatchOutcome::Transient(msg) => {
                                for (line, _) in &parsed_records[lo..] {
                                    remaining_lines.push(line.clone());
                                }
                                transient_err = Some(msg);
                                aborted = true;
                                break;
                            }
                        }
                    } else {
                        let mid = lo + (hi - lo) / 2;
                        let left_vals: Vec<Value> = parsed_records[lo..mid]
                            .iter()
                            .map(|(_, v)| v.clone())
                            .collect();
                        match send_event_batch(client, &left_vals).await {
                            BatchOutcome::Accepted(n) => {
                                flushed += n;
                                if !hub_proven_healthy {
                                    hub_proven_healthy = true;
                                    confirmed_rejected.append(&mut pending_rejected);
                                }
                                stack.push((mid, hi));
                            }
                            BatchOutcome::Poison(_) => {
                                stack.push((mid, hi));
                                stack.push((lo, mid));
                            }
                            BatchOutcome::Transient(msg) => {
                                for (line, _) in &parsed_records[lo..] {
                                    remaining_lines.push(line.clone());
                                }
                                transient_err = Some(msg);
                                aborted = true;
                                break;
                            }
                        }
                    }
                }
                if aborted {
                    break;
                }
                idx = end;
            }
        }
    }

    if !hub_proven_healthy && !pending_rejected.is_empty() {
        let reason = pending_rejected
            .first()
            .map(|(_, r)| r.as_str())
            .unwrap_or("hub rejected batch");
        write_stuck_marker(spool, reason);
        return Err(format!(
            "fleet hub rejected all spooled events without accepting any; spool preserved ({reason})"
        ));
    }

    // Durable order: write dead-letter BEFORE rewriting the spool so no rejected
    // event is ever silently lost.
    if !confirmed_rejected.is_empty() {
        append_dead_letter_records(spool, &confirmed_rejected)?;
    }

    if remaining_lines.is_empty() {
        let _ = fs::remove_file(spool);
        clear_stuck_marker(spool);
    } else {
        let mut content = remaining_lines.join("\n");
        content.push('\n');
        write_file_atomic_private(spool, content.as_bytes())?;
    }

    if let Some(err) = transient_err {
        return Err(err);
    }
    Ok(flushed)
}

fn has_pending_message_spools(spool_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(spool_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with("messages-v1-")
            && name_str.ends_with(".jsonl")
            && !name_str.ends_with(".rejected.jsonl")
            && !name_str.ends_with(".stuck.jsonl")
        {
            if let Ok(meta) = entry.metadata() {
                if meta.len() > 0 {
                    return true;
                }
            }
        }
    }
    false
}

fn run_flush() -> CommandOutcome {
    let env = Env::from_process();
    let node_id = resolve_node_id(&env);
    let Some(brigade_home) = env.absolute_brigade_home() else {
        return CommandOutcome::err(1, "error: BRIGADE_HOME must be an absolute path");
    };
    let spool_dir = brigade_home.join("fleet-spool");
    if fs::symlink_metadata(&spool_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return CommandOutcome::err(1, "error: refusing symlinked fleet-spool directory");
    }
    let spool_path = spool_dir.join(format!("{}.jsonl", sanitize_spool_node_id(&node_id)));

    let event_res: Result<usize, String> = if !spool_path.exists() {
        Ok(0)
    } else {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                return CommandOutcome::err(1, format!("error: runtime init failed: {err}"));
            }
        };
        let spool_clone = spool_path.clone();
        rt.block_on(async move {
            let client = FleetClient::from_env(&env).map_err(|e| e.to_string())?;
            flush_event_spool_async(&client, &spool_clone).await
        })
    };

    let msg_error: Option<String> = if has_pending_message_spools(&spool_dir) {
        Some(
            "pending message spool files found; Rust message spool flush is not yet ported"
                .to_string(),
        )
    } else {
        None
    };

    let mut warnings = Vec::new();
    let stdout_line = match &event_res {
        Ok(count) => format!("flushed {count} spooled event(s) for node {node_id}"),
        Err(err) => {
            warnings.push(format!(
                "warning: could not flush fleet events: {}",
                safe_cell(err)
            ));
            format!("flushed 0 message(s) for node {node_id}")
        }
    };
    if let Some(err) = &msg_error {
        warnings.push(format!(
            "warning: could not flush fleet messages: {}",
            safe_cell(err)
        ));
    }

    let exit_code = if event_res.is_err() || msg_error.is_some() {
        1
    } else {
        0
    };
    CommandOutcome {
        exit_code,
        stdout: Some(stdout_line),
        stderr: if warnings.is_empty() {
            None
        } else {
            Some(warnings.join("\n"))
        },
    }
}
