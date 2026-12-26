//! `brigade hub` CLI wiring for isolated MCP connector profiles.
//!
//! Ports `src/brigade/cli/hub_connector.py` (`brigade hub connector ...`):
//! `list`, `show`, `setup`, `update`, `remove`, `install-service`, `doctor`,
//! and `canary`. Live MCP serving (`serve`) and any unknown `hub` subcommand
//! stay on the explicit `NotPorted` path (exit 3).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_fleet_client::FleetClient;
use brigade_fleet_client::home::{Env, SettingsRequest, load_fleet_settings};
use brigade_fleet_client::messages::{
    MessageAuthority, MessageCredential, read_message_token_file,
};
use brigade_fleet_client::node::{new_token_hex, resolve_node_id};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

const INSTANCE_SCHEMA: &str = "brigade.grokbot.connector-instance.v1";
const PACK_SCHEMA: &str = "brigade.grokbot.connector-pack.v1";
const PACK_VERSION: &str = "1.0.0";
const MAX_CONFIG_BYTES: u64 = 65_536;
const REMOVED_IN: &str = "0.32.0";
const REPLACEMENT: &str =
    "Use brigade hub connector setup --id cloud-agent with independent credentials.";
const METADATA_PATH: &str = "/.well-known/oauth-protected-resource";
const RESERVED_PORTS: &[u16] = &[8766, 8767, 8768, 8771, 8773, 8777, 8778, 8781, 8782];
const RETIRED_PROFILES: &[&str] = &["grokbot-memory", "grokbot-inbox"];
const RETIRED_PACKS: &[&str] = &[
    "fleet-steward",
    "obsidian-operator",
    "t3-dispatch",
    "operations-relay",
    "operator",
    "repository-scout",
    "implementation-worker",
];

const DOT_TOOLS: &[&str] = &[
    "dot_t3_capabilities",
    "fleet_answer",
    "fleet_approve",
    "fleet_capacity",
    "fleet_cloud",
    "fleet_digest",
    "fleet_doctor",
    "fleet_followup",
    "fleet_hub_policy",
    "fleet_interrupt",
    "fleet_models",
    "fleet_overview",
    "fleet_policy",
    "fleet_recent",
    "fleet_report_session",
    "fleet_sessions",
    "fleet_status",
    "fleet_submit",
    "fleet_wait",
    "fleet_work_burn",
    "fleet_work_list",
    "fleet_work_next",
    "fleet_work_show",
    "handoff_write",
    "inbox_ack",
    "inbox_list",
    "inbox_reply",
    "memory_card",
    "memory_search",
    "message_send",
    "message_status",
    "skill_get",
    "skill_search",
];

const DUET_TOOLS: &[&str] = &[
    "duet_capabilities",
    "fleet_cloud",
    "fleet_digest",
    "fleet_hub_policy",
    "fleet_models",
    "fleet_overview",
    "fleet_policy",
    "fleet_sessions",
    "fleet_work_burn",
    "fleet_work_list",
    "fleet_work_next",
    "fleet_work_show",
    "handoff_write",
    "inbox_ack",
    "inbox_list",
    "inbox_reply",
    "memory_card",
    "memory_search",
    "message_send",
    "message_status",
    "skill_get",
    "skill_search",
];

const CLOUD_AGENT_TOOLS: &[&str] = &["handoff_write", "memory_card", "memory_search"];

#[derive(Clone, Copy)]
struct Profile {
    id: &'static str,
    label: &'static str,
    default_bind: &'static str,
    runtime_schema: &'static str,
    unit_name: &'static str,
    tools: &'static [&'static str],
    fleet_dispatch: bool,
    principal_memory: bool,
}

const PROFILES: &[Profile] = &[
    Profile {
        id: "dot",
        label: "Dot",
        default_bind: "127.0.0.1:8779",
        runtime_schema: "brigade.dot.runtime.v1",
        unit_name: "brigade-dot.service",
        tools: DOT_TOOLS,
        fleet_dispatch: true,
        principal_memory: false,
    },
    Profile {
        id: "duet",
        label: "Duet",
        default_bind: "127.0.0.1:8780",
        runtime_schema: "brigade.duet.runtime.v1",
        unit_name: "brigade-duet.service",
        tools: DUET_TOOLS,
        fleet_dispatch: false,
        principal_memory: false,
    },
    Profile {
        id: "cloud-agent",
        label: "Cloud agent",
        default_bind: "127.0.0.1:8783",
        runtime_schema: "brigade.cloud-agent.runtime.v1",
        unit_name: "brigade-cloud-agent.service",
        tools: CLOUD_AGENT_TOOLS,
        fleet_dispatch: false,
        principal_memory: true,
    },
];

#[derive(Debug, Args)]
pub struct HubArgs {
    #[command(subcommand)]
    pub command: HubCommand,
}

#[derive(Debug, Subcommand)]
pub enum HubCommand {
    /// Manage isolated MCP connector profiles.
    Connector(HubConnectorArgs),
    /// Unported `hub` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct HubConnectorArgs {
    #[command(subcommand)]
    pub command: HubConnectorCommand,
}

#[derive(Debug, Subcommand)]
pub enum HubConnectorCommand {
    /// List packaged connector profiles and installed bind state.
    List(HubConnectorListArgs),
    /// Show one connector profile.
    Show(HubConnectorIdArgs),
    /// Preview or apply connector profile setup.
    Setup(HubConnectorSetupArgs),
    /// Run connector health checks.
    Doctor(HubConnectorIdArgs),
    /// Run connector canary checks against the local endpoint.
    Canary(HubConnectorIdArgs),
    /// Render or install the connector systemd user unit.
    #[command(name = "install-service")]
    InstallService(HubConnectorInstallServiceArgs),
    /// Preview or apply connector profile update.
    Update(HubConnectorApplyArgs),
    /// Preview or apply connector profile removal.
    Remove(HubConnectorRemoveArgs),
    /// Serve the connector MCP listener (not ported yet).
    Serve(HubConnectorServeArgs),
    /// Unported `hub connector` subcommands (explicit exit 3).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

#[derive(Debug, Args)]
pub struct HubConnectorListArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct HubConnectorIdArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
}

#[derive(Debug, Args)]
pub struct HubConnectorSetupArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub bind: Option<String>,
    #[arg(long = "allow-host")]
    pub allowed_hosts: Vec<String>,
    #[arg(long = "allow-origin")]
    pub allowed_origins: Vec<String>,
    #[arg(long = "runtime-path")]
    pub runtime_path: PathBuf,
    #[arg(long)]
    pub apply: bool,
}

#[derive(Debug, Args)]
pub struct HubConnectorApplyArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub apply: bool,
}

#[derive(Debug, Args)]
pub struct HubConnectorRemoveArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub apply: bool,
    #[arg(long = "unit-dir")]
    pub unit_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct HubConnectorInstallServiceArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub apply: bool,
    #[arg(long = "out-dir")]
    pub out_dir: Option<PathBuf>,
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct HubConnectorServeArgs {
    #[arg(long, default_value = ".")]
    pub target: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub bind: Option<String>,
    #[arg(long = "allow-host")]
    pub allowed_hosts: Vec<String>,
    #[arg(long = "allow-origin")]
    pub allowed_origins: Vec<String>,
}

pub fn dispatch(args: &HubArgs) -> CommandOutcome {
    match &args.command {
        HubCommand::Connector(c) => dispatch_connector(c),
        HubCommand::Unported(rest) => not_ported_subcommand("hub", rest),
    }
}

fn dispatch_connector(args: &HubConnectorArgs) -> CommandOutcome {
    match &args.command {
        HubConnectorCommand::List(a) => {
            let target = expand_user(&a.target);
            let packs = list_packs(&target);
            CommandOutcome::ok(json_pretty(&Value::Array(packs)))
        }
        HubConnectorCommand::Show(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match show_pack(&a.id, &target) {
                Ok(pack) => CommandOutcome::ok(json_pretty(&pack)),
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Setup(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match run_setup(&target, a) {
                Ok(val) => CommandOutcome::ok(json_pretty(&val)),
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Update(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match run_update(&target, &a.id, a.apply) {
                Ok(val) => CommandOutcome::ok(json_pretty(&val)),
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Remove(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            let unit_dir = a.unit_dir.as_deref().map(expand_user);
            match run_remove(&target, &a.id, a.apply, unit_dir.as_deref()) {
                Ok(val) => CommandOutcome::ok(json_pretty(&val)),
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::InstallService(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match run_install_service(&target, a) {
                Ok(out) => out,
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Doctor(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match run_doctor(&target, &a.id) {
                Ok(checks) => {
                    let failed = checks
                        .iter()
                        .any(|c| c.get("status").and_then(Value::as_str) == Some("fail"));
                    CommandOutcome {
                        exit_code: u8::from(failed),
                        stdout: Some(json_pretty(&Value::Array(checks))),
                        stderr: None,
                    }
                }
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Canary(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            let target = expand_user(&a.target);
            match run_canary(&target, &a.id) {
                Ok(result) => {
                    let ok = result.get("ok").and_then(Value::as_bool) == Some(true);
                    CommandOutcome {
                        exit_code: u8::from(!ok),
                        stdout: Some(json_pretty(&result)),
                        stderr: None,
                    }
                }
                Err(()) => refused(),
            }
        }
        HubConnectorCommand::Serve(a) => {
            if let Some(out) = retired_outcome(&a.id) {
                return out;
            }
            CommandOutcome::not_ported("hub connector serve")
        }
        HubConnectorCommand::Unported(rest) => not_ported_subcommand("hub connector", rest),
    }
}

fn refused() -> CommandOutcome {
    CommandOutcome::err(2, "error: connector configuration or operation refused")
}

fn retired_outcome(id: &str) -> Option<CommandOutcome> {
    if RETIRED_PACKS.contains(&id) {
        let mut units = format!("brigade-grokbot-{id}.service");
        if id == "t3-dispatch" {
            units.push_str(
                " brigade-grokbot-t3-watch.timer brigade-grokbot-t3-intake.timer \
                 brigade-grokbot-t3-watch.service brigade-grokbot-t3-intake.service",
            );
        }
        return Some(CommandOutcome::err(
            2,
            format!(
                "error: hub connector {id}: this was removed in {REMOVED_IN}. {REPLACEMENT} \
                 Stop installed units: systemctl --user disable --now {units}"
            ),
        ));
    }
    if RETIRED_PROFILES.contains(&id) {
        let units =
            format!("brigade-{id}.service brigade-{id}-watch.service brigade-{id}-watch.timer");
        return Some(CommandOutcome::err(
            2,
            format!(
                "error: hub connector {id}: this was removed in {REMOVED_IN}. {REPLACEMENT} \
                 Stop installed units: systemctl --user disable --now {units}"
            ),
        ));
    }
    None
}

fn profile_for(pack_id: &str) -> Result<Profile, ()> {
    PROFILES.iter().copied().find(|p| p.id == pack_id).ok_or(())
}

fn instance_config_path(target: &Path, pack_id: &str) -> Result<PathBuf, ()> {
    profile_for(pack_id)?;
    if pack_id == "cloud-agent" {
        Ok(target
            .join(".brigade")
            .join("connectors")
            .join("cloud-agent")
            .join("instance.json"))
    } else {
        Ok(target
            .join(".brigade")
            .join("grokbot")
            .join("packs")
            .join(format!("{pack_id}.json")))
    }
}

fn parse_bind(value: &str) -> Result<(String, u16), ()> {
    let mut parts = value.split(':');
    let host = parts.next().ok_or(())?;
    let port_str = parts.next().ok_or(())?;
    if parts.next().is_some() || host.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(());
    }
    let port: u16 = port_str.parse().map_err(|_| ())?;
    if port == 0 {
        return Err(());
    }
    Ok((host.to_string(), port))
}

fn is_loopback(host: &str) -> bool {
    if host == "localhost" {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn valid_host(value: &str) -> bool {
    !value.is_empty() && value.len() <= 253 && value.split('.').all(|part| !part.is_empty())
}

fn valid_origin(value: &str) -> bool {
    let rest = if let Some(r) = value.strip_prefix("https://") {
        r
    } else if let Some(r) = value.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    let (host, port) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return false;
    }
    if let Some(p) = port {
        if p.is_empty()
            || p.len() > 5
            || p.starts_with('0')
            || !p.bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        if p.parse::<u16>().is_err() {
            return false;
        }
    }
    true
}

fn valid_public_route(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let Some(rest) = value.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
    })
}

fn parse_version(value: &str) -> Result<(u64, u64, u64), ()> {
    let mut parts = value.split('.');
    let major = parts.next().ok_or(())?;
    let minor = parts.next().ok_or(())?;
    let patch = parts.next().ok_or(())?;
    if parts.next().is_some() {
        return Err(());
    }
    let parse_part = |s: &str| -> Result<u64, ()> {
        if s.is_empty()
            || (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(());
        }
        s.parse::<u64>().map_err(|_| ())
    };
    Ok((parse_part(major)?, parse_part(minor)?, parse_part(patch)?))
}

fn has_symlink_component(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

fn read_regular_text(path: &Path) -> Result<String, ()> {
    if has_symlink_component(path) {
        return Err(());
    }
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_CONFIG_BYTES {
        return Err(());
    }
    let mut file = fs::File::open(path).map_err(|_| ())?;
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return Err(());
    }
    String::from_utf8(buf).map_err(|_| ())
}

#[cfg(unix)]
fn is_owner_private(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn is_owner_private(_meta: &fs::Metadata) -> bool {
    true
}

fn write_text_atomic(path: &Path, content: &str, mode: u32) -> Result<(), ()> {
    if has_symlink_component(path) {
        return Err(());
    }
    let parent = path.parent().ok_or(())?;
    fs::create_dir_all(parent).map_err(|_| ())?;
    if has_symlink_component(parent) {
        return Err(());
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(());
        }
    }
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let suffix = new_token_hex().map_err(|_| ())?;
    let tmp_path = parent.join(format!(".{name}.{suffix}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = opts.open(&tmp_path).map_err(|_| ())?;
    if file.write_all(content.as_bytes()).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(());
    }
    drop(file);
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct RuntimeSummary {
    schema: String,
    auth_mode: String,
    auth_token_file: Option<PathBuf>,
    auth_audience: Option<String>,
    auth_resource: Option<String>,
    state_dir: PathBuf,
    workspace: PathBuf,
    bin_brigade: PathBuf,
    hub_principal: String,
    hub_node_id: String,
    hub_message_token_file: PathBuf,
}

fn load_runtime_summary(
    path: &Path,
    expected_schema: &str,
    planned_token: bool,
) -> Result<RuntimeSummary, ()> {
    if !path.is_absolute() {
        return Err(());
    }
    let text = read_regular_text(path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !is_owner_private(&meta) {
        return Err(());
    }
    let raw: Value = serde_json::from_str(&text).map_err(|_| ())?;
    let obj = raw.as_object().ok_or(())?;
    let schema = obj.get("schema").and_then(Value::as_str).ok_or(())?;
    if schema != expected_schema {
        return Err(());
    }
    let auth = obj.get("auth").and_then(Value::as_object).ok_or(())?;
    let default_mode = if expected_schema == "brigade.cloud-agent.runtime.v1" {
        "token"
    } else {
        "access"
    };
    let auth_mode = auth
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or(default_mode)
        .to_string();
    let (auth_token_file, auth_audience, auth_resource) = match auth_mode.as_str() {
        "token" => {
            if expected_schema != "brigade.cloud-agent.runtime.v1" {
                return Err(());
            }
            let tf_str = auth.get("token_file").and_then(Value::as_str).ok_or(())?;
            let tf = PathBuf::from(tf_str);
            if !tf.is_absolute() {
                return Err(());
            }
            if !planned_token {
                validate_listener_token_file(&tf)?;
            }
            (Some(tf), None, None)
        }
        "access" => {
            let aud = auth
                .get("audience")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(())?;
            let res = auth
                .get("resource")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(())?;
            let _issuer = auth
                .get("issuer")
                .and_then(Value::as_str)
                .filter(|s| s.starts_with("https://"))
                .ok_or(())?;
            let _team = auth
                .get("team_domain")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or(())?;
            let _email = auth
                .get("approved_email")
                .and_then(Value::as_str)
                .filter(|s| s.contains('@'))
                .ok_or(())?;
            (None, Some(aud.to_string()), Some(res.to_string()))
        }
        _ => return Err(()),
    };

    let paths = obj.get("paths").and_then(Value::as_object).ok_or(())?;
    let state_dir = PathBuf::from(paths.get("state_dir").and_then(Value::as_str).ok_or(())?);
    let workspace = PathBuf::from(paths.get("workspace").and_then(Value::as_str).ok_or(())?);
    if !state_dir.is_absolute() || !workspace.is_absolute() {
        return Err(());
    }
    let bin = paths.get("bin").and_then(Value::as_object).ok_or(())?;
    let mut bin_brigade = None;
    for req_bin in ["brigade", "git", "gh"] {
        let p = PathBuf::from(bin.get(req_bin).and_then(Value::as_str).ok_or(())?);
        if !p.is_absolute() {
            return Err(());
        }
        if req_bin == "brigade" {
            bin_brigade = Some(p);
        }
    }
    let bin_brigade = bin_brigade.ok_or(())?;
    if let Some(octo_val) = bin.get("octopool") {
        let p = PathBuf::from(octo_val.as_str().ok_or(())?);
        if !p.is_absolute() {
            return Err(());
        }
    }

    let hub = obj.get("hub").and_then(Value::as_object).ok_or(())?;
    let hub_principal = hub
        .get("principal")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(())?
        .to_string();
    let hub_node_id = hub
        .get("node_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(())?
        .to_string();
    let hub_message_token_file = PathBuf::from(
        hub.get("message_token_file")
            .and_then(Value::as_str)
            .ok_or(())?,
    );
    if !hub_message_token_file.is_absolute() {
        return Err(());
    }

    Ok(RuntimeSummary {
        schema: schema.to_string(),
        auth_mode,
        auth_token_file,
        auth_audience,
        auth_resource,
        state_dir,
        workspace,
        bin_brigade,
        hub_principal,
        hub_node_id,
        hub_message_token_file,
    })
}

fn validate_listener_token_file(path: &Path) -> Result<(), ()> {
    let secret = read_message_token_file(path).map_err(|_| ())?;
    let bytes = secret.expose().as_bytes();
    if !(43..=512).contains(&bytes.len()) {
        return Err(());
    }
    for n in 1..=8 {
        if bytes.len() >= n && bytes.len() % n == 0 {
            let pattern = &bytes[..n];
            if bytes.chunks(n).all(|c| c == pattern) {
                return Err(());
            }
        }
    }
    Ok(())
}

fn validate_instance_payload(
    payload: &Value,
    pack_id: &str,
    planned_token: bool,
) -> Result<(Map<String, Value>, RuntimeSummary), ()> {
    let profile = profile_for(pack_id)?;
    let obj = payload.as_object().ok_or(())?;
    let required = [
        "schema",
        "pack_id",
        "pack_version",
        "bind",
        "allowed_hosts",
        "allowed_origins",
        "public_route",
        "runtime_path",
    ];
    for key in required {
        if !obj.contains_key(key) {
            return Err(());
        }
    }
    for key in obj.keys() {
        if !required.contains(&key.as_str()) && key != "host_local" {
            return Err(());
        }
    }
    if obj.get("schema").and_then(Value::as_str) != Some(INSTANCE_SCHEMA)
        || obj.get("pack_id").and_then(Value::as_str) != Some(pack_id)
    {
        return Err(());
    }
    let version = obj.get("pack_version").and_then(Value::as_str).ok_or(())?;
    parse_version(version)?;
    let bind = obj.get("bind").and_then(Value::as_str).ok_or(())?;
    let (host, _) = parse_bind(bind)?;
    if !is_loopback(&host) {
        return Err(());
    }
    let hosts = obj
        .get("allowed_hosts")
        .and_then(Value::as_array)
        .ok_or(())?;
    let origins = obj
        .get("allowed_origins")
        .and_then(Value::as_array)
        .ok_or(())?;
    if hosts
        .iter()
        .any(|v| v.as_str().is_none_or(|s| !valid_host(s)))
        || origins
            .iter()
            .any(|v| v.as_str().is_none_or(|s| !valid_origin(s)))
    {
        return Err(());
    }
    let public_route = obj.get("public_route").and_then(Value::as_str).ok_or(())?;
    if !valid_public_route(public_route) {
        return Err(());
    }
    if let Some(hl) = obj.get("host_local") {
        if !hl.is_boolean() {
            return Err(());
        }
    }
    let runtime_path = PathBuf::from(obj.get("runtime_path").and_then(Value::as_str).ok_or(())?);
    let runtime = load_runtime_summary(&runtime_path, profile.runtime_schema, planned_token)?;
    Ok((obj.clone(), runtime))
}

fn load_instance_config(
    target: &Path,
    pack_id: &str,
) -> Result<(Map<String, Value>, RuntimeSummary), ()> {
    let path = instance_config_path(target, pack_id)?;
    let text = read_regular_text(&path)?;
    let value: Value = serde_json::from_str(&text).map_err(|_| ())?;
    validate_instance_payload(&value, pack_id, false)
}

fn list_packs(target: &Path) -> Vec<Value> {
    PROFILES
        .iter()
        .map(|profile| {
            let mut obj = Map::new();
            obj.insert("schema".into(), json!(PACK_SCHEMA));
            obj.insert("id".into(), json!(profile.id));
            obj.insert("version".into(), json!(PACK_VERSION));
            obj.insert("kind".into(), json!("connector"));
            obj.insert("instance".into(), json!(profile.id));
            obj.insert("default_bind".into(), json!(profile.default_bind));
            obj.insert("public_route".into(), json!(""));
            obj.insert("tools".into(), json!(profile.tools));
            obj.insert("installed_bind".into(), Value::Null);
            obj.insert("reachability".into(), Value::Null);

            if let Ok(path) = instance_config_path(target, profile.id) {
                if path.exists() || path.is_symlink() {
                    let parsed = read_regular_text(&path)
                        .and_then(|t| serde_json::from_str::<Value>(&t).map_err(|_| ()))
                        .and_then(|v| {
                            let bind = v
                                .as_object()
                                .and_then(|m| m.get("bind"))
                                .and_then(Value::as_str)
                                .ok_or(())?;
                            parse_bind(bind)?;
                            Ok(bind.to_string())
                        });
                    match parsed {
                        Ok(bind) => {
                            obj.insert("installed_bind".into(), json!(bind));
                            obj.insert("reachability".into(), json!("host-local"));
                        }
                        Err(()) => {
                            obj.insert("status".into(), json!("invalid"));
                        }
                    }
                }
            }
            Value::Object(obj)
        })
        .collect()
}

fn show_pack(pack_id: &str, target: &Path) -> Result<Value, ()> {
    profile_for(pack_id)?;
    list_packs(target)
        .into_iter()
        .find(|p| p.get("id").and_then(Value::as_str) == Some(pack_id))
        .ok_or(())
}

fn bind_port_from_existing_config(path: &Path) -> Result<Option<u16>, ()> {
    if !path.exists() && !path.is_symlink() {
        return Ok(None);
    }
    let text = read_regular_text(path)?;
    let val: Value = serde_json::from_str(&text).map_err(|_| ())?;
    let bind = val
        .as_object()
        .and_then(|m| m.get("bind"))
        .and_then(Value::as_str)
        .ok_or(())?;
    let (_, port) = parse_bind(bind)?;
    Ok(Some(port))
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    let ca = a.canonicalize().unwrap_or_else(|_| a.to_path_buf());
    let cb = b.canonicalize().unwrap_or_else(|_| b.to_path_buf());
    ca == cb
}

fn isolated_from_neighbors(target: &Path, runtime: &RuntimeSummary) -> Result<bool, ()> {
    for other in PROFILES {
        if other.runtime_schema == runtime.schema {
            continue;
        }
        let neighbor_path = instance_config_path(target, other.id)?;
        if !neighbor_path.exists() && !neighbor_path.is_symlink() {
            continue;
        }
        let (_, other_rt) = load_instance_config(target, other.id)?;
        if runtime.hub_principal == other_rt.hub_principal {
            return Ok(false);
        }
        if same_canonical_path(
            &runtime.hub_message_token_file,
            &other_rt.hub_message_token_file,
        ) {
            return Ok(false);
        }
        if same_canonical_path(&runtime.state_dir, &other_rt.state_dir) {
            return Ok(false);
        }
        if let (Some(a1), Some(a2)) = (&runtime.auth_audience, &other_rt.auth_audience) {
            if a1 == a2 {
                return Ok(false);
            }
        }
        if let (Some(r1), Some(r2)) = (&runtime.auth_resource, &other_rt.auth_resource) {
            if r1 == r2 {
                return Ok(false);
            }
        }
        if let (Some(t1), Some(t2)) = (&runtime.auth_token_file, &other_rt.auth_token_file) {
            if same_canonical_path(t1, t2) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn ensure_listener_token(path: &Path) -> Result<bool, ()> {
    if path.exists() || path.is_symlink() {
        return Ok(false);
    }
    if has_symlink_component(path) {
        return Err(());
    }
    if let Some(parent) = path.parent() {
        if has_symlink_component(parent) {
            return Err(());
        }
    }
    let token = format!(
        "{}{}",
        new_token_hex().map_err(|_| ())?,
        new_token_hex().map_err(|_| ())?
    );
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(_) => return Err(()),
    };
    if file.write_all(token.as_bytes()).is_err() || file.sync_all().is_err() {
        let _ = fs::remove_file(path);
        return Err(());
    }
    Ok(true)
}

fn run_setup(target: &Path, args: &HubConnectorSetupArgs) -> Result<Value, ()> {
    let profile = profile_for(&args.id)?;
    let bind = args
        .bind
        .clone()
        .unwrap_or_else(|| profile.default_bind.to_string());
    let hosts: Vec<String> = args
        .allowed_hosts
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let origins: Vec<String> = args
        .allowed_origins
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let runtime_path_str = args.runtime_path.to_str().ok_or(())?.to_string();

    let payload = json!({
        "schema": INSTANCE_SCHEMA,
        "pack_id": profile.id,
        "pack_version": PACK_VERSION,
        "bind": bind,
        "allowed_hosts": hosts,
        "allowed_origins": origins,
        "public_route": "",
        "runtime_path": runtime_path_str,
    });

    let mut generated_token: Option<PathBuf> = None;
    if profile.id == "cloud-agent" {
        let raw_text = read_regular_text(&args.runtime_path)?;
        let raw: Value = serde_json::from_str(&raw_text).map_err(|_| ())?;
        let auth = raw
            .as_object()
            .and_then(|m| m.get("auth"))
            .and_then(Value::as_object)
            .ok_or(())?;
        let mode = auth.get("mode").and_then(Value::as_str).unwrap_or("token");
        if mode == "token" {
            let tf = PathBuf::from(auth.get("token_file").and_then(Value::as_str).ok_or(())?);
            if !tf.is_absolute() {
                return Err(());
            }
            if !tf.exists() {
                generated_token = Some(tf);
            }
        }
    }

    let (_, runtime) = validate_instance_payload(&payload, profile.id, generated_token.is_some())?;
    let (_, port) = parse_bind(&bind)?;

    let mut reserved: BTreeSet<u16> = RESERVED_PORTS.iter().copied().collect();
    for other in PROFILES {
        if other.id != profile.id {
            if let Ok((_, p)) = parse_bind(other.default_bind) {
                reserved.insert(p);
            }
        }
    }

    let self_path = instance_config_path(target, profile.id)?;
    let mut check_paths = Vec::new();
    let packs_dir = target.join(".brigade").join("grokbot").join("packs");
    if let Ok(entries) = fs::read_dir(&packs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("json") {
                check_paths.push(p);
            }
        }
    }
    for legacy in ["operator", "repository-scout", "implementation-worker"] {
        check_paths.push(
            target
                .join(".brigade")
                .join("grokbot")
                .join(format!("{legacy}.json")),
        );
    }
    for other in PROFILES {
        if other.id != profile.id {
            if let Ok(p) = instance_config_path(target, other.id) {
                check_paths.push(p);
            }
        }
    }
    for path in check_paths {
        if path == self_path {
            continue;
        }
        if let Some(occupied) = bind_port_from_existing_config(&path)? {
            reserved.insert(occupied);
        }
    }
    if reserved.contains(&port) {
        return Err(());
    }

    if profile.id == "cloud-agent" && !isolated_from_neighbors(target, &runtime)? {
        return Err(());
    }

    let rel_config = instance_config_path(Path::new("."), profile.id)?;
    let mut writes = vec![rel_config.to_string_lossy().into_owned()];
    if let Some(ref gen_path) = generated_token {
        writes.push(gen_path.to_string_lossy().into_owned());
    }

    if args.apply {
        let mut created_token = false;
        if let Some(ref gen_path) = generated_token {
            created_token = ensure_listener_token(gen_path)?;
        }
        if validate_instance_payload(&payload, profile.id, false).is_err() {
            if created_token {
                if let Some(ref gen_path) = generated_token {
                    let _ = fs::remove_file(gen_path);
                }
            }
            return Err(());
        }
        let body = format!("{}\n", json_pretty(&payload));
        if write_text_atomic(&self_path, &body, 0o600).is_err() {
            if created_token {
                if let Some(ref gen_path) = generated_token {
                    let _ = fs::remove_file(gen_path);
                }
            }
            return Err(());
        }
    }

    Ok(json!({
        "action": "setup",
        "apply": args.apply,
        "pack_id": profile.id,
        "bind": bind,
        "writes": writes,
    }))
}

fn run_update(target: &Path, pack_id: &str, apply: bool) -> Result<Value, ()> {
    let (config, _) = load_instance_config(target, pack_id)?;
    let from_version = config
        .get("pack_version")
        .and_then(Value::as_str)
        .ok_or(())?;
    if parse_version(from_version)? != (1, 0, 0) {
        return Err(());
    }
    Ok(json!({
        "action": "update",
        "apply": apply,
        "pack_id": pack_id,
        "from_version": from_version,
        "to_version": PACK_VERSION,
    }))
}

fn assert_removable(path: &Path, config_file: bool) -> Result<(), ()> {
    if has_symlink_component(path) {
        return Err(());
    }
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(());
    }
    if config_file && !is_owner_private(&meta) {
        return Err(());
    }
    Ok(())
}

fn run_remove(
    target: &Path,
    pack_id: &str,
    apply: bool,
    unit_dir: Option<&Path>,
) -> Result<Value, ()> {
    let profile = profile_for(pack_id)?;
    let config_path = instance_config_path(target, pack_id)?;
    let mut paths = vec![(config_path, true)];
    if let Some(ud) = unit_dir {
        let ud_meta = fs::symlink_metadata(ud).map_err(|_| ())?;
        if ud_meta.file_type().is_symlink() || !ud_meta.is_dir() {
            return Err(());
        }
        let unit = ud.join(profile.unit_name);
        let u_meta = fs::symlink_metadata(&unit).map_err(|_| ())?;
        if u_meta.file_type().is_symlink() || !u_meta.is_file() {
            return Err(());
        }
        paths.push((unit, false));
    }
    let mut present = Vec::new();
    for (p, is_cfg) in paths {
        if p.exists() || p.is_symlink() {
            assert_removable(&p, is_cfg)?;
            present.push(p);
        }
    }
    if apply {
        for p in &present {
            fs::remove_file(p).map_err(|_| ())?;
        }
    }
    let path_strings: Vec<String> = present
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    Ok(json!({
        "action": "remove",
        "apply": apply,
        "pack_id": pack_id,
        "paths": path_strings,
    }))
}

fn systemd_quote(value: &str) -> Result<String, ()> {
    if value.is_empty()
        || value.contains('$')
        || value.contains('%')
        || value.chars().any(char::is_control)
    {
        return Err(());
    }
    let unquoted_ok = value.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if unquoted_ok {
        Ok(value.to_string())
    } else {
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }
}

fn resolve_service_exec_prefix(bin_brigade: &Path) -> Vec<String> {
    if let Ok(mut file) = fs::File::open(bin_brigade) {
        let mut head = [0u8; 256];
        if let Ok(n) = file.read(&mut head) {
            if let Ok(text) = std::str::from_utf8(&head[..n]) {
                if let Some(first_line) = text.lines().next() {
                    if let Some(shebang) = first_line.strip_prefix("#!") {
                        let parts: Vec<&str> = shebang.split_whitespace().collect();
                        if let Some(interp) = parts.first() {
                            let interp_path = Path::new(interp);
                            if interp_path.is_absolute()
                                && interp_path
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .is_some_and(|name| name.starts_with("python"))
                            {
                                return vec![
                                    (*interp).to_string(),
                                    "-I".to_string(),
                                    "-m".to_string(),
                                    "brigade".to_string(),
                                ];
                            }
                        }
                    }
                }
            }
        }
    }
    vec![bin_brigade.to_string_lossy().into_owned()]
}

fn render_unit(target: &Path, pack_id: &str) -> Result<String, ()> {
    let profile = profile_for(pack_id)?;
    let target_abs = target.canonicalize().map_err(|_| ())?;
    let (instance, _) = load_instance_config(&target_abs, pack_id)?;
    let runtime_path = PathBuf::from(
        instance
            .get("runtime_path")
            .and_then(Value::as_str)
            .ok_or(())?,
    );
    let runtime = load_runtime_summary(&runtime_path, profile.runtime_schema, false)?;
    let bind = instance.get("bind").and_then(Value::as_str).ok_or(())?;

    let mut argv = resolve_service_exec_prefix(&runtime.bin_brigade);
    argv.extend([
        "hub".to_string(),
        "connector".to_string(),
        "serve".to_string(),
        "--id".to_string(),
        profile.id.to_string(),
        "--target".to_string(),
        target_abs.to_string_lossy().into_owned(),
        "--bind".to_string(),
        bind.to_string(),
    ]);
    for (flag, key) in [
        ("--allow-host", "allowed_hosts"),
        ("--allow-origin", "allowed_origins"),
    ] {
        if let Some(arr) = instance.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    argv.push(flag.to_string());
                    argv.push(s.to_string());
                }
            }
        }
    }
    let mut quoted_args = Vec::with_capacity(argv.len());
    for arg in &argv {
        quoted_args.push(systemd_quote(arg)?);
    }
    let command = quoted_args.join(" ");
    let wd = systemd_quote(&runtime.state_dir.to_string_lossy())?;
    Ok(format!(
        "# Generated by brigade hub connector install-service.\n\
         # Unit: {}\n\
         [Unit]\n\
         Description=Brigade {} MCP listener\n\
         After=network.target\n\n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={wd}\n\
         ExecStart={command}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         NoNewPrivileges=yes\n\
         UMask=0077\n\
         PrivateTmp=no\n\n\
         [Install]\n\
         WantedBy=default.target",
        profile.unit_name, profile.label
    ))
}

fn run_install_service(
    target: &Path,
    args: &HubConnectorInstallServiceArgs,
) -> Result<CommandOutcome, ()> {
    let profile = profile_for(&args.id)?;
    let rendered = render_unit(target, profile.id)?;
    if !args.apply {
        return Ok(CommandOutcome::ok(rendered));
    }
    let Some(out_dir_raw) = args.out_dir.as_deref() else {
        return Err(());
    };
    let out_dir = expand_user(out_dir_raw);
    let unit_path = out_dir.join(profile.unit_name);
    if !args.force && (unit_path.exists() || unit_path.is_symlink()) {
        return Err(());
    }
    write_text_atomic(&unit_path, &format!("{rendered}\n"), 0o644)?;
    Ok(CommandOutcome::ok(json_pretty(&json!({
        "action": "install-service",
        "apply": true,
        "pack_id": profile.id,
        "paths": [unit_path.to_string_lossy()],
    }))))
}

fn decode_chunked_body(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let (size_line, after_size) = rest.split_once("\r\n")?;
        let hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(hex, 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        if after_size.len() < size + 2 {
            return None;
        }
        let chunk = after_size.get(..size)?;
        let trailer = after_size.get(size..size + 2)?;
        if trailer != "\r\n" {
            return None;
        }
        out.push_str(chunk);
        rest = after_size.get(size + 2..)?;
    }
}

fn probe_loopback_http(bind: &str, method: &str, path: &str) -> (u16, Option<Value>) {
    let Ok((host, port)) = parse_bind(bind) else {
        return (0, None);
    };
    let connect_host =
        if matches!(host.as_str(), "localhost" | "0.0.0.0" | "::" | "") || host.starts_with("::") {
            "127.0.0.1"
        } else {
            host.as_str()
        };
    let Ok(ip) = connect_host.parse::<IpAddr>() else {
        return (0, None);
    };
    let addr = SocketAddr::new(ip, port);
    let timeout = Duration::from_secs(2);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return (0, None);
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "{method} {path} HTTP/1.0\r\nHost: {connect_host}:{port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return (0, None);
    }
    let mut raw = Vec::new();
    if stream.take(65_536).read_to_end(&mut raw).is_err() {
        return (0, None);
    }
    let text = String::from_utf8_lossy(&raw);
    let (headers, raw_body) = match text.split_once("\r\n\r\n") {
        Some((h, b)) => (h, Some(b)),
        None => (text.as_ref(), None),
    };
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let is_chunked = headers.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = raw_body.and_then(|b| {
        if is_chunked {
            decode_chunked_body(b).and_then(|decoded| serde_json::from_str::<Value>(&decoded).ok())
        } else {
            serde_json::from_str::<Value>(b).ok()
        }
    });
    (status, body)
}

fn check_row(name: &str, ok: bool) -> Value {
    json!({
        "check": name,
        "status": if ok { "ok" } else { "fail" },
    })
}

fn has_local_markdown_cards(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if has_local_markdown_cards(&path) {
                return true;
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("md") {
            return true;
        }
    }
    false
}

fn check_hub_identity(runtime: &RuntimeSummary) -> Result<(), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "runtime_error".to_string())?;
    rt.block_on(async {
        let env = Env::from_process();
        let token_path = runtime
            .hub_message_token_file
            .to_str()
            .ok_or_else(|| "invalid_config".to_string())?
            .to_string();
        let authority = MessageAuthority::capture(&env, MessageCredential::File(token_path))
            .map_err(|e| e.code().unwrap_or("hub_credential_invalid").to_string())?;
        let client = FleetClient::from_env(&env)
            .map_err(|e| e.code().unwrap_or("hub_unavailable").to_string())?;
        let principal = client
            .message_identity(&authority, &env, None)
            .await
            .map_err(|e| e.code().unwrap_or("hub_unavailable").to_string())?;
        if principal != runtime.hub_principal {
            return Err("principal_mismatch".to_string());
        }
        Ok(())
    })
}

fn run_doctor(target: &Path, pack_id: &str) -> Result<Vec<Value>, ()> {
    let profile = profile_for(pack_id)?;
    let mut checks = Vec::new();
    let Ok((config, runtime)) = load_instance_config(target, pack_id) else {
        checks.push(check_row("config", false));
        return Ok(checks);
    };
    checks.push(check_row("config", true));

    let state_ok = !has_symlink_component(&runtime.state_dir)
        && (runtime.state_dir.is_dir()
            || (!runtime.state_dir.exists()
                && runtime.state_dir.parent().is_some_and(Path::is_dir)));
    checks.push(check_row("state", state_ok));

    if profile.id == "cloud-agent" {
        checks.push(json!({
            "check": "auth-mode",
            "status": "ok",
            "mode": runtime.auth_mode,
        }));
    }

    if runtime.auth_mode == "access" {
        checks.push(check_row(
            "access-config",
            runtime.auth_audience.is_some() && runtime.auth_resource.is_some(),
        ));
    } else {
        let token_ok = runtime.auth_token_file.as_deref().is_some_and(|tf| {
            validate_listener_token_file(tf).is_ok()
                && !same_canonical_path(tf, &runtime.hub_message_token_file)
        });
        checks.push(check_row("token-config", token_ok));
    }

    let hub_token_ok = read_message_token_file(&runtime.hub_message_token_file).is_ok();
    checks.push(check_row("hub-token", hub_token_ok));

    if profile.id == "dot" {
        let env = Env::from_process();
        let node_ok = load_fleet_settings(
            &env,
            SettingsRequest {
                strict: true,
                ..SettingsRequest::default()
            },
        )
        .is_ok_and(|settings| {
            let nid = resolve_node_id(&env);
            !settings.node_token.is_empty() && nid != "unknown" && nid == runtime.hub_node_id
        });
        checks.push(check_row("node-credential", node_ok));
    }

    if !profile.fleet_dispatch {
        match check_hub_identity(&runtime) {
            Ok(()) => checks.push(check_row("hub-identity", true)),
            Err(reason) => checks.push(json!({
                "check": "hub-identity",
                "status": "fail",
                "reason": reason,
            })),
        }
        let iso_ok = isolated_from_neighbors(target, &runtime).unwrap_or(false);
        checks.push(check_row("isolation", iso_ok));
        if profile.principal_memory {
            let cards_dir = runtime.workspace.join("memory").join("cards");
            checks.push(check_row(
                "local-cards",
                !has_local_markdown_cards(&cards_dir),
            ));
        }
    }

    let bind = config.get("bind").and_then(Value::as_str).unwrap_or("");
    let (status, _) = probe_loopback_http(bind, "POST", "/mcp");
    checks.push(check_row("endpoint", status == 401));
    Ok(checks)
}

fn run_canary(target: &Path, pack_id: &str) -> Result<Value, ()> {
    let profile = profile_for(pack_id)?;
    let Ok((config, runtime)) = load_instance_config(target, pack_id) else {
        return Ok(json!({
            "ok": false,
            "pack_id": profile.id,
            "reason": "config",
        }));
    };
    let bind = config.get("bind").and_then(Value::as_str).unwrap_or("");
    let (mcp_status, _) = probe_loopback_http(bind, "POST", "/mcp");
    if mcp_status != 401 {
        return Ok(json!({
            "ok": false,
            "pack_id": profile.id,
            "reason": "auth",
        }));
    }
    if runtime.auth_mode == "access" {
        let (meta_status, meta_body) = probe_loopback_http(bind, "GET", METADATA_PATH);
        let expected_res = runtime.auth_resource.as_deref();
        let actual_res = meta_body
            .as_ref()
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("resource"))
            .and_then(Value::as_str);
        if meta_status != 200 || actual_res != expected_res {
            return Ok(json!({
                "ok": false,
                "pack_id": profile.id,
                "reason": "metadata",
            }));
        }
    }
    Ok(json!({
        "ok": true,
        "pack_id": profile.id,
    }))
}
