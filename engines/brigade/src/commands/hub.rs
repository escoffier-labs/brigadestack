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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use brigade_fleet_client::FleetClient;
use brigade_fleet_client::home::{
    Env, SettingsRequest, constant_time_eq, load_fleet_settings, open_nonblocking_nofollow,
    read_fleet_section, read_private_file_strict, resolve_token_path, verify_private_directory,
    verify_safe_ancestor_directory,
};
use brigade_fleet_client::messages::{
    MessageAuthority, MessageCredential, read_message_token_file,
};
use brigade_fleet_client::node::{new_token_hex, resolve_node_id};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::{expand_user, json_pretty, not_ported_subcommand};

mod access_auth;

const INSTANCE_SCHEMA: &str = "brigade.grokbot.connector-instance.v1";
const PACK_SCHEMA: &str = "brigade.grokbot.connector-pack.v1";
const PACK_VERSION: &str = "1.0.0";
const MAX_CONFIG_BYTES: u64 = 65_536;
const REMOVED_IN: &str = "0.32.0";
const REPLACEMENT: &str =
    "Use brigade hub connector setup --id cloud-agent with independent credentials.";
const METADATA_PATH: &str = access_auth::ACCESS_METADATA_PATH;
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

const DUET_DISPATCH_TOOLS: &[&str] = &[
    "fleet_capacity",
    "fleet_followup",
    "fleet_interrupt",
    "fleet_recent",
    "fleet_status",
    "fleet_submit",
    "fleet_wait",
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
    /// Serve the connector MCP listener on loopback.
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
            let target = expand_user(&a.target);
            run_serve(&target, a)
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

fn valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

fn valid_host(value: &str) -> bool {
    if value.is_empty() || value.len() > 253 {
        return false;
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'[' | b']' | b'-'))
    {
        return false;
    }
    let (host_part, port_part) = if let Some(rest) = value.strip_prefix('[') {
        let Some((ipv6, tail)) = rest.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        if tail.is_empty() {
            return true;
        }
        let Some(p) = tail.strip_prefix(':') else {
            return false;
        };
        return !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|port| port != 0);
    } else if let Some((h, p)) = value.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (value, None)
    };
    if let Some(p) = port_part {
        if p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || !p.parse::<u16>().is_ok_and(|port| port != 0)
        {
            return false;
        }
    }
    host_part.parse::<std::net::Ipv4Addr>().is_ok() || valid_dns_hostname(host_part)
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
    let mut file = open_nonblocking_nofollow(path).map_err(|_| ())?;
    let meta = file.metadata().map_err(|_| ())?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_BYTES {
        return Err(());
    }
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

struct UniqueJsonParser<'a> {
    src: &'a str,
    pos: usize,
    depth: usize,
}

impl<'a> UniqueJsonParser<'a> {
    fn skip_ws(&mut self) {
        let bytes = self.src.as_bytes();
        while self.pos < bytes.len() && matches!(bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        let bytes = self.src.as_bytes();
        if self.peek() != Some(b'"') {
            return Err(());
        }
        let start = self.pos;
        self.pos += 1;
        while self.pos < bytes.len() {
            match bytes[self.pos] {
                b'\\' => {
                    self.pos += 2;
                }
                b'"' => {
                    self.pos += 1;
                    return serde_json::from_str::<String>(&self.src[start..self.pos])
                        .map_err(|_| ());
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(())
    }

    fn parse_value(&mut self) -> Result<Value, ()> {
        self.skip_ws();
        if self.depth > 64 {
            return Err(());
        }
        let b = self.peek().ok_or(())?;
        match b {
            b'{' => {
                self.depth += 1;
                self.pos += 1;
                let mut map = Map::new();
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    if map.contains_key(&key) {
                        return Err(());
                    }
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(());
                    }
                    self.pos += 1;
                    let val = self.parse_value()?;
                    map.insert(key, val);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b'}') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(Value::Object(map));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                self.depth += 1;
                self.pos += 1;
                let mut arr = Vec::new();
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Value::Array(arr));
                }
                loop {
                    let val = self.parse_value()?;
                    arr.push(val);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b']') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(Value::Array(arr));
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'"' => Ok(Value::String(self.parse_string()?)),
            _ => {
                let start = self.pos;
                let bytes = self.src.as_bytes();
                while self.pos < bytes.len()
                    && !matches!(
                        bytes[self.pos],
                        b',' | b']' | b'}' | b' ' | b'\t' | b'\r' | b'\n'
                    )
                {
                    self.pos += 1;
                }
                serde_json::from_str::<Value>(&self.src[start..self.pos]).map_err(|_| ())
            }
        }
    }
}

fn parse_json_unique_keys(text: &str) -> Result<Value, ()> {
    let mut parser = UniqueJsonParser {
        src: text,
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.src.len() {
        return Err(());
    }
    Ok(val)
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
struct ParsedToolGrants {
    classes: BTreeSet<String>,
    deny: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct RuntimeSummary {
    schema: String,
    auth_mode: String,
    auth_token_file: Option<PathBuf>,
    auth_team_domain: Option<String>,
    auth_issuer: Option<String>,
    auth_approved_email: Option<String>,
    auth_audience: Option<String>,
    auth_resource: Option<String>,
    state_dir: PathBuf,
    workspace: PathBuf,
    fleet_config: Option<PathBuf>,
    dispatch_enabled: bool,
    messaging_enabled: bool,
    tool_grants: Option<ParsedToolGrants>,
    bin_brigade: PathBuf,
    hub_principal: String,
    hub_node_id: String,
    hub_message_token_file: PathBuf,
}

fn check_object_keys(
    obj: &Map<String, Value>,
    required: &[&str],
    optional: &[&str],
) -> Result<(), ()> {
    for req in required {
        if !obj.contains_key(*req) {
            return Err(());
        }
    }
    for key in obj.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(());
        }
    }
    Ok(())
}

fn non_empty_str(val: Option<&Value>) -> Result<&str, ()> {
    val.and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(())
}

fn absolute_path_value(val: Option<&Value>) -> Result<PathBuf, ()> {
    let raw = non_empty_str(val)?;
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        return Err(());
    }
    Ok(p)
}

fn valid_principal(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("agent:") else {
        return false;
    };
    let bytes = rest.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_lowercase_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch)) {
            return false;
        }
    }
    true
}

fn valid_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_recipient(s: &str) -> bool {
    valid_principal(s)
        || (s.len() == 36
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-'))
}

fn valid_repo_name(s: &str) -> bool {
    let Some((owner, repo)) = s.split_once('/') else {
        return false;
    };
    if repo.contains('/') || owner.is_empty() || repo.is_empty() {
        return false;
    }
    let ok = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    ok(owner) && ok(repo)
}

fn valid_https_url(raw: &str) -> Result<String, ()> {
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(());
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (authority, None),
    };
    if !valid_dns_hostname(host) {
        return Err(());
    }
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err() {
            return Err(());
        }
    }
    Ok(raw.to_string())
}

fn valid_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && !s.chars().any(char::is_whitespace)
}

struct ParsedAccessAuth {
    team_domain: String,
    issuer: String,
    audience: String,
    approved_email: String,
    resource: String,
}

fn parse_access_auth(
    auth: &Map<String, Value>,
    allow_mode_key: bool,
) -> Result<ParsedAccessAuth, ()> {
    let required = [
        "issuer",
        "team_domain",
        "audience",
        "approved_email",
        "resource",
    ];
    let optional: &[&str] = if allow_mode_key { &["mode"] } else { &[] };
    check_object_keys(auth, &required, optional)?;
    let team_domain = non_empty_str(auth.get("team_domain"))?;
    if !valid_dns_hostname(team_domain) {
        return Err(());
    }
    let issuer = valid_https_url(non_empty_str(auth.get("issuer"))?)?;
    if issuer != format!("https://{team_domain}") {
        return Err(());
    }
    let audience = non_empty_str(auth.get("audience"))?;
    if audience.len() != 64
        || !audience
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(());
    }
    let approved_email = non_empty_str(auth.get("approved_email"))?;
    if !valid_email(approved_email) {
        return Err(());
    }
    let resource = valid_https_url(non_empty_str(auth.get("resource"))?)?;
    Ok(ParsedAccessAuth {
        team_domain: team_domain.to_string(),
        issuer,
        audience: audience.to_string(),
        approved_email: approved_email.to_string(),
        resource,
    })
}

fn validate_optional_notify(obj: &Map<String, Value>) -> Result<(), ()> {
    if let Some(val) = obj.get("notify_command") {
        let arr = val.as_array().filter(|a| !a.is_empty()).ok_or(())?;
        for (idx, item) in arr.iter().enumerate() {
            let s = non_empty_str(Some(item))?;
            if idx == 0 && !Path::new(s).is_absolute() {
                return Err(());
            }
        }
    }
    Ok(())
}

fn validate_optional_tool_grants(
    obj: &Map<String, Value>,
    profile_tools: &[&str],
) -> Result<Option<ParsedToolGrants>, ()> {
    let Some(val) = obj.get("tool_grants") else {
        return Ok(None);
    };
    let policy = val.as_object().ok_or(())?;
    check_object_keys(policy, &["classes", "deny"], &[])?;
    let classes = policy
        .get("classes")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(())?;
    let deny = policy.get("deny").and_then(Value::as_array).ok_or(())?;
    let mut seen_classes = BTreeSet::new();
    for c in classes {
        let s = non_empty_str(Some(c))?;
        if !matches!(s, "read" | "messaging" | "dispatch" | "memory_write")
            || !seen_classes.insert(s.to_string())
        {
            return Err(());
        }
    }
    let mut seen_deny = BTreeSet::new();
    for d in deny {
        let s = non_empty_str(Some(d))?;
        if !profile_tools.contains(&s) || !seen_deny.insert(s.to_string()) {
            return Err(());
        }
    }
    Ok(Some(ParsedToolGrants {
        classes: seen_classes,
        deny: seen_deny,
    }))
}

fn validate_optional_assignments(obj: &Map<String, Value>) -> Result<(), ()> {
    let Some(val) = obj.get("assignments") else {
        return Ok(());
    };
    let data = val.as_object().ok_or(())?;
    check_object_keys(data, &["repositories"], &[])?;
    let repos = data
        .get("repositories")
        .and_then(Value::as_array)
        .filter(|a| a.len() <= 64)
        .ok_or(())?;
    let mut seen = BTreeSet::new();
    for r in repos {
        let s = non_empty_str(Some(r))?;
        if !valid_repo_name(s) || !seen.insert(s) {
            return Err(());
        }
    }
    Ok(())
}

fn validate_owner_authorization(val: Option<&Value>) -> Result<(), ()> {
    let data = val.and_then(Value::as_object).ok_or(())?;
    check_object_keys(data, &["version", "text"], &[])?;
    let version = non_empty_str(data.get("version"))?;
    if version.len() > 64 || !version.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return Err(());
    }
    let text = non_empty_str(data.get("text"))?;
    if text.len() > 4096 {
        return Err(());
    }
    Ok(())
}

fn validate_dispatch_limits(val: &Value) -> Result<(), ()> {
    let data = val.as_object().ok_or(())?;
    check_object_keys(
        data,
        &[],
        &[
            "repositories",
            "max_open",
            "daily_limit",
            "prompt_max_bytes",
        ],
    )?;
    for (key, max_val) in [
        ("max_open", 20_u64),
        ("daily_limit", 200_u64),
        ("prompt_max_bytes", 32_768_u64),
    ] {
        if let Some(v) = data.get(key) {
            let n = v.as_u64().ok_or(())?;
            if !(1..=max_val).contains(&n) {
                return Err(());
            }
        }
    }
    if let Some(v) = data.get("repositories") {
        let arr = v.as_array().filter(|a| a.len() <= 256).ok_or(())?;
        for item in arr {
            let s = non_empty_str(Some(item))?;
            if !valid_alias(s) {
                return Err(());
            }
        }
    }
    Ok(())
}

fn load_runtime_summary(
    path: &Path,
    expected_schema: &str,
    planned_token: bool,
) -> Result<RuntimeSummary, ()> {
    if !path.is_absolute() {
        return Err(());
    }
    let bytes = read_private_file_strict(path, MAX_CONFIG_BYTES as usize).map_err(|_| ())?;
    let text = String::from_utf8(bytes).map_err(|_| ())?;
    let raw = parse_json_unique_keys(&text)?;
    let obj = raw.as_object().ok_or(())?;
    let schema = non_empty_str(obj.get("schema"))?;
    if schema != expected_schema {
        return Err(());
    }

    let is_cloud = expected_schema == "brigade.cloud-agent.runtime.v1";
    let is_dot = expected_schema == "brigade.dot.runtime.v1";
    let is_duet = expected_schema == "brigade.duet.runtime.v1";
    if !is_cloud && !is_dot && !is_duet {
        return Err(());
    }

    let messaging_enabled = if is_cloud {
        match obj.get("messaging_enabled") {
            Some(v) => v.as_bool().ok_or(())?,
            None => false,
        }
    } else {
        false
    };
    let dispatch_paths_required = if is_cloud {
        check_object_keys(
            obj,
            &["schema", "auth", "paths", "hub"],
            &["notify_command", "messaging_enabled", "tool_grants"],
        )?;
        false
    } else if is_dot {
        check_object_keys(
            obj,
            &[
                "schema",
                "auth",
                "paths",
                "hub",
                "dispatch_enabled",
                "events_enabled",
                "digest_pr_repo",
                "callback_hosts",
                "owner_authorization",
            ],
            &[
                "notify_command",
                "messaging_enabled",
                "memory_push",
                "assignments",
                "tool_grants",
                "dispatch_limits",
            ],
        )?;
        obj.get("dispatch_enabled")
            .and_then(Value::as_bool)
            .ok_or(())?;
        obj.get("events_enabled")
            .and_then(Value::as_bool)
            .ok_or(())?;
        if let Some(v) = obj.get("messaging_enabled") {
            v.as_bool().ok_or(())?;
        }
        if let Some(v) = obj.get("memory_push") {
            v.as_bool().ok_or(())?;
        }
        if !valid_repo_name(non_empty_str(obj.get("digest_pr_repo"))?) {
            return Err(());
        }
        let callbacks = obj
            .get("callback_hosts")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .ok_or(())?;
        for h in callbacks {
            if !valid_dns_hostname(non_empty_str(Some(h))?) {
                return Err(());
            }
        }
        validate_owner_authorization(obj.get("owner_authorization"))?;
        if let Some(dl) = obj.get("dispatch_limits") {
            validate_dispatch_limits(dl)?;
        }
        validate_optional_assignments(obj)?;
        true
    } else {
        check_object_keys(
            obj,
            &[
                "schema",
                "auth",
                "paths",
                "hub",
                "messaging_enabled",
                "digest_pr_repo",
            ],
            &[
                "notify_command",
                "skills_deny",
                "memory_push",
                "dispatch_enabled",
                "owner_authorization",
                "dispatch_limits",
                "assignments",
                "tool_grants",
            ],
        )?;
        obj.get("messaging_enabled")
            .and_then(Value::as_bool)
            .ok_or(())?;
        if let Some(v) = obj.get("memory_push") {
            v.as_bool().ok_or(())?;
        }
        if !valid_repo_name(non_empty_str(obj.get("digest_pr_repo"))?) {
            return Err(());
        }
        let enabled = match obj.get("dispatch_enabled") {
            Some(v) => v.as_bool().ok_or(())?,
            None => false,
        };
        if enabled {
            validate_owner_authorization(obj.get("owner_authorization"))?;
            if let Some(dl) = obj.get("dispatch_limits") {
                validate_dispatch_limits(dl)?;
            }
        } else if obj.contains_key("owner_authorization") || obj.contains_key("dispatch_limits") {
            return Err(());
        }
        if let Some(sd) = obj.get("skills_deny") {
            let arr = sd.as_array().filter(|a| a.len() <= 256).ok_or(())?;
            let mut seen = BTreeSet::new();
            for item in arr {
                let s = non_empty_str(Some(item))?;
                let b = s.as_bytes();
                let valid = (3..=64).contains(&b.len())
                    && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
                    && b[1..]
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
                if !valid || !seen.insert(s) {
                    return Err(());
                }
            }
        }
        validate_optional_assignments(obj)?;
        enabled
    };

    validate_optional_notify(obj)?;
    let duet_grant_tools: Vec<&str>;
    let profile_tools: &[&str] = if is_cloud {
        &[
            "handoff_write",
            "inbox_ack",
            "inbox_list",
            "inbox_reply",
            "memory_card",
            "memory_search",
            "message_send",
        ]
    } else if is_duet {
        duet_grant_tools = DUET_TOOLS
            .iter()
            .chain(DUET_DISPATCH_TOOLS.iter())
            .copied()
            .collect();
        &duet_grant_tools
    } else {
        DOT_TOOLS
    };
    let tool_grants = validate_optional_tool_grants(obj, profile_tools)?;

    let auth = obj.get("auth").and_then(Value::as_object).ok_or(())?;
    let (
        auth_mode,
        auth_token_file,
        auth_team_domain,
        auth_issuer,
        auth_approved_email,
        auth_audience,
        auth_resource,
    ) = if is_cloud {
        let mode = match auth.get("mode") {
            Some(v) => v.as_str().ok_or(())?,
            None => "token",
        };
        match mode {
            "token" => {
                check_object_keys(auth, &["token_file"], &["mode"])?;
                let tf = absolute_path_value(auth.get("token_file"))?;
                if !planned_token {
                    validate_listener_token_file(&tf)?;
                }
                ("token".to_string(), Some(tf), None, None, None, None, None)
            }
            "access" => {
                let parsed = parse_access_auth(auth, true)?;
                (
                    "access".to_string(),
                    None,
                    Some(parsed.team_domain),
                    Some(parsed.issuer),
                    Some(parsed.approved_email),
                    Some(parsed.audience),
                    Some(parsed.resource),
                )
            }
            _ => return Err(()),
        }
    } else {
        let parsed = parse_access_auth(auth, false)?;
        (
            "access".to_string(),
            None,
            Some(parsed.team_domain),
            Some(parsed.issuer),
            Some(parsed.approved_email),
            Some(parsed.audience),
            Some(parsed.resource),
        )
    };

    let paths = obj.get("paths").and_then(Value::as_object).ok_or(())?;
    let fleet_config = if dispatch_paths_required {
        check_object_keys(
            paths,
            &["state_dir", "workspace", "fleet_config", "bin"],
            &[],
        )?;
        Some(absolute_path_value(paths.get("fleet_config"))?)
    } else {
        check_object_keys(paths, &["state_dir", "workspace", "bin"], &[])?;
        None
    };
    let state_dir = absolute_path_value(paths.get("state_dir"))?;
    let workspace = absolute_path_value(paths.get("workspace"))?;
    let bin = paths.get("bin").and_then(Value::as_object).ok_or(())?;
    if dispatch_paths_required {
        check_object_keys(bin, &["t3_fleet", "brigade", "git", "gh"], &["octopool"])?;
        let _ = absolute_path_value(bin.get("t3_fleet"))?;
    } else {
        check_object_keys(bin, &["brigade", "git", "gh"], &["octopool"])?;
    }
    let bin_brigade = absolute_path_value(bin.get("brigade"))?;
    let _ = absolute_path_value(bin.get("git"))?;
    let _ = absolute_path_value(bin.get("gh"))?;
    if let Some(octo_val) = bin.get("octopool") {
        let _ = absolute_path_value(Some(octo_val))?;
    }

    let hub = obj.get("hub").and_then(Value::as_object).ok_or(())?;
    check_object_keys(
        hub,
        &[
            "principal",
            "node_id",
            "message_token_file",
            "poll_seconds",
            "recipients",
        ],
        &[],
    )?;
    let hub_principal = non_empty_str(hub.get("principal"))?.to_string();
    if !valid_principal(&hub_principal) {
        return Err(());
    }
    if is_cloud && hub_principal != "agent:cloud-agent" {
        return Err(());
    }
    if is_duet && hub_principal != "agent:duet" {
        return Err(());
    }
    let hub_node_id = non_empty_str(hub.get("node_id"))?.to_string();
    if !valid_lowercase_uuid(&hub_node_id) {
        return Err(());
    }
    let poll_seconds = hub.get("poll_seconds").and_then(Value::as_u64).ok_or(())?;
    if !(10..=300).contains(&poll_seconds) {
        return Err(());
    }
    let recipients = hub.get("recipients").and_then(Value::as_object).ok_or(())?;
    if recipients.len() > 16 {
        return Err(());
    }
    for (alias, recip) in recipients {
        if !valid_alias(alias) || !valid_recipient(non_empty_str(Some(recip))?) {
            return Err(());
        }
    }
    let hub_message_token_file = absolute_path_value(hub.get("message_token_file"))?;

    if let Some(ref tf) = auth_token_file {
        require_credential_isolation(tf, Some(&hub_message_token_file), planned_token)?;
    }

    Ok(RuntimeSummary {
        schema: schema.to_string(),
        auth_mode,
        auth_token_file,
        auth_team_domain,
        auth_issuer,
        auth_approved_email,
        auth_audience,
        auth_resource,
        state_dir,
        workspace,
        fleet_config,
        dispatch_enabled: dispatch_paths_required,
        messaging_enabled,
        tool_grants,
        bin_brigade,
        hub_principal,
        hub_node_id,
        hub_message_token_file,
    })
}

fn validate_listener_token_file(path: &Path) -> Result<Vec<u8>, ()> {
    let secret = read_message_token_file(path).map_err(|_| ())?;
    let bytes = secret.expose().as_bytes().to_vec();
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
    Ok(bytes)
}

fn require_credential_isolation(
    listener: &Path,
    hub_token_file: Option<&Path>,
    planned: bool,
) -> Result<(), ()> {
    let value = if planned && !listener.exists() && !listener.is_symlink() {
        None
    } else {
        Some(validate_listener_token_file(listener)?)
    };
    let env = Env::from_process();
    let settings = load_fleet_settings(
        &env,
        SettingsRequest {
            strict: true,
            ..SettingsRequest::default()
        },
    )
    .map_err(|_| ())?;
    let mut paths: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(htf) = hub_token_file {
        paths.push((htf.to_path_buf(), false));
    }
    if let Some(config_path) = env.fleet_config_path(true).map_err(|_| ())? {
        let section = read_fleet_section(&config_path, true).map_err(|_| ())?;
        for raw in [
            section.node_token_file.as_deref(),
            section.token_file.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let resolved = resolve_token_path(&env, trimmed, &config_path).ok_or(())?;
                paths.push((resolved, true));
            }
        }
    }
    for (other, allow_symlink) in paths {
        if same_location(listener, &other) {
            return Err(());
        }
        if other.exists() || (!allow_symlink && other.is_symlink()) {
            let open_path = if allow_symlink {
                fs::canonicalize(&other).map_err(|_| ())?
            } else {
                other.clone()
            };
            let mut file = open_nonblocking_nofollow(&open_path).map_err(|_| ())?;
            let mut buf = Vec::new();
            Read::by_ref(&mut file)
                .take(4097)
                .read_to_end(&mut buf)
                .map_err(|_| ())?;
            if buf.len() > 4096 {
                return Err(());
            }
            if let Some(ref listener_bytes) = value {
                let other_trimmed = String::from_utf8_lossy(&buf).trim().as_bytes().to_vec();
                if constant_time_eq(listener_bytes, &other_trimmed) {
                    return Err(());
                }
            }
        }
    }
    if let Some(ref listener_bytes) = value {
        if !settings.node_token.is_empty()
            && constant_time_eq(listener_bytes, settings.node_token.expose().as_bytes())
        {
            return Err(());
        }
        if !settings.admin_token.is_empty()
            && constant_time_eq(listener_bytes, settings.admin_token.expose().as_bytes())
        {
            return Err(());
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

fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

/// Resolve symlinks along `path` even when the final target does not exist yet
/// (matching Python's `Path.resolve()` for planned-path collision checks).
fn resolve_path_lexically(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut cur = path.to_path_buf();
    for _ in 0..40 {
        let mut suffix: Vec<OsString> = Vec::new();
        let mut prefix = cur.as_path();
        loop {
            if let Ok(canon) = fs::canonicalize(prefix) {
                let mut rebuilt = canon;
                for part in suffix.into_iter().rev() {
                    rebuilt.push(part);
                }
                return normalize_lexical(&rebuilt);
            }
            if let Ok(meta) = fs::symlink_metadata(prefix) {
                if meta.file_type().is_symlink() {
                    if let Ok(target) = fs::read_link(prefix) {
                        let mut next = if target.is_absolute() {
                            target
                        } else {
                            prefix
                                .parent()
                                .unwrap_or_else(|| Path::new("/"))
                                .join(target)
                        };
                        for part in suffix.into_iter().rev() {
                            next.push(part);
                        }
                        cur = normalize_lexical(&next);
                        break;
                    }
                }
            }
            match (prefix.parent(), prefix.file_name()) {
                (Some(parent), Some(name)) => {
                    suffix.push(name.to_os_string());
                    prefix = parent;
                }
                _ => return normalize_lexical(&cur),
            }
        }
    }
    normalize_lexical(&cur)
}

fn same_location(a: &Path, b: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) {
            return ma.dev() == mb.dev() && ma.ino() == mb.ino();
        }
    }
    resolve_path_lexically(a) == resolve_path_lexically(b)
}

fn same_token_content(left: &Path, right: &Path) -> bool {
    let left_exists = fs::symlink_metadata(left).is_ok();
    let right_exists = fs::symlink_metadata(right).is_ok();
    if !left_exists || !right_exists {
        return false;
    }
    let (Ok(a), Ok(b)) = (
        read_message_token_file(left),
        read_message_token_file(right),
    ) else {
        // Fail closed if an existing token file cannot be read.
        return true;
    };
    constant_time_eq(a.expose().as_bytes(), b.expose().as_bytes())
}

fn isolated_from_retired(target: &Path, runtime: &RuntimeSummary) -> Result<bool, ()> {
    for name in RETIRED_PROFILES {
        let instance_path = target
            .join(".brigade")
            .join("grokbot")
            .join("packs")
            .join(format!("{name}.json"));
        if fs::symlink_metadata(&instance_path).is_err() {
            continue;
        }
        let text = read_regular_text(&instance_path)?;
        let config = parse_json_unique_keys(&text)?;
        let cfg_obj = config.as_object().ok_or(())?;
        if cfg_obj.get("pack_id").and_then(Value::as_str) != Some(*name)
            || cfg_obj.get("schema").and_then(Value::as_str) != Some(INSTANCE_SCHEMA)
        {
            return Err(());
        }
        let rt_path = absolute_path_value(cfg_obj.get("runtime_path"))?;
        let raw_bytes =
            read_private_file_strict(&rt_path, MAX_CONFIG_BYTES as usize).map_err(|_| ())?;
        let raw_text = String::from_utf8(raw_bytes).map_err(|_| ())?;
        let raw = parse_json_unique_keys(&raw_text)?;
        let raw_obj = raw.as_object().ok_or(())?;
        let expected_retired_schema = format!("brigade.{name}.runtime.v1");
        if raw_obj.get("schema").and_then(Value::as_str) != Some(expected_retired_schema.as_str()) {
            return Err(());
        }
        let hub = raw_obj.get("hub").and_then(Value::as_object).ok_or(())?;
        let paths = raw_obj.get("paths").and_then(Value::as_object).ok_or(())?;
        let auth = raw_obj.get("auth").and_then(Value::as_object).ok_or(())?;
        let principal = non_empty_str(hub.get("principal"))?;
        let token = absolute_path_value(hub.get("message_token_file"))?;
        let state = absolute_path_value(paths.get("state_dir"))?;
        let audience = auth.get("audience").and_then(Value::as_str).ok_or(())?;
        let resource = auth.get("resource").and_then(Value::as_str).ok_or(())?;

        let mut our_tokens = vec![runtime.hub_message_token_file.as_path()];
        if let Some(ref tf) = runtime.auth_token_file {
            our_tokens.push(tf.as_path());
        }
        let token_shared = our_tokens
            .iter()
            .any(|t| same_location(t, &token) || same_token_content(t, &token));
        let access_shared = (runtime.schema != "brigade.cloud-agent.runtime.v1"
            || runtime.auth_mode == "access")
            && (runtime.auth_audience.as_deref() == Some(audience)
                || runtime.auth_resource.as_deref() == Some(resource));
        if runtime.hub_principal == principal
            || token_shared
            || same_location(&runtime.state_dir, &state)
            || access_shared
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn isolated_from_neighbors(target: &Path, runtime: &RuntimeSummary) -> Result<bool, ()> {
    for other in PROFILES {
        if other.runtime_schema == runtime.schema {
            continue;
        }
        let neighbor_path = instance_config_path(target, other.id)?;
        if fs::symlink_metadata(&neighbor_path).is_err() {
            continue;
        }
        let (_, other_rt) = load_instance_config(target, other.id)?;
        if runtime.hub_principal == other_rt.hub_principal {
            return Ok(false);
        }
        if same_location(
            &runtime.hub_message_token_file,
            &other_rt.hub_message_token_file,
        ) || same_token_content(
            &runtime.hub_message_token_file,
            &other_rt.hub_message_token_file,
        ) {
            return Ok(false);
        }
        if same_location(&runtime.state_dir, &other_rt.state_dir) {
            return Ok(false);
        }
        // Python `lifecycle.py:648-655`: dispatch-enabled `duet` must not share
        // `paths.fleet_config` with `dot`.
        if ((other.id == "dot" && runtime.dispatch_enabled)
            || (runtime.schema == "brigade.dot.runtime.v1" && other_rt.dispatch_enabled))
            && matches!(
                (&runtime.fleet_config, &other_rt.fleet_config),
                (Some(fc1), Some(fc2)) if same_location(fc1, fc2)
            )
        {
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
            if same_location(t1, t2) || same_token_content(t1, t2) {
                return Ok(false);
            }
        }
        if let Some(ref t1) = runtime.auth_token_file {
            if same_location(t1, &other_rt.hub_message_token_file)
                || same_token_content(t1, &other_rt.hub_message_token_file)
            {
                return Ok(false);
            }
        }
        if let Some(ref t2) = other_rt.auth_token_file {
            if same_location(t2, &runtime.hub_message_token_file)
                || same_token_content(t2, &runtime.hub_message_token_file)
            {
                return Ok(false);
            }
        }
    }
    isolated_from_retired(target, runtime)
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
    if !args.runtime_path.is_absolute() {
        return Err(());
    }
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
        let raw_bytes = read_private_file_strict(&args.runtime_path, MAX_CONFIG_BYTES as usize)
            .map_err(|_| ())?;
        let raw_text = String::from_utf8(raw_bytes).map_err(|_| ())?;
        let raw = parse_json_unique_keys(&raw_text)?;
        let auth = raw
            .as_object()
            .and_then(|m| m.get("auth"))
            .and_then(Value::as_object)
            .ok_or(())?;
        let mode = match auth.get("mode") {
            Some(v) => v.as_str().ok_or(())?,
            None => "token",
        };
        if mode == "token" {
            let tf = absolute_path_value(auth.get("token_file"))?;
            match fs::symlink_metadata(&tf) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    generated_token = Some(tf);
                }
                Ok(_) => {}
                Err(_) => return Err(()),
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

    if !profile.fleet_dispatch && !isolated_from_neighbors(target, &runtime)? {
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
    if config_file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let euid = brigade_fleet_client::home::current_effective_uid().ok_or(())?;
            if meta.uid() != euid || (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
                return Err(());
            }
        }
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

/// Resolve the Python `module_argv` prefix for `ExecStart` while Rust
/// `hub connector serve` remains `NotPorted` (exit 3). Refuses any native
/// binary (including copies of the Rust CLI) or non-Python shell wrapper so
/// generated units never crash-loop on exit 3.
fn resolve_python_serve_prefix(bin_brigade: &Path) -> Result<Vec<String>, ()> {
    if let Ok(exe) = std::env::current_exe() {
        if same_location(bin_brigade, &exe) {
            return Err(());
        }
    }
    let mut file = match fs::File::open(bin_brigade) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(vec![
                "python3".to_string(),
                "-m".to_string(),
                "brigade".to_string(),
            ]);
        }
        Err(_) => return Err(()),
    };
    let mut head = [0u8; 256];
    let n = file.read(&mut head).map_err(|_| ())?;
    let slice = &head[..n];
    if !slice.starts_with(b"#!") {
        return Err(());
    }
    let line_end = slice
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(slice.len());
    let shebang = std::str::from_utf8(&slice[2..line_end])
        .map_err(|_| ())?
        .trim();
    let mut parts = shebang.split_ascii_whitespace();
    let first = parts.next().ok_or(())?;
    let first_name = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if first_name.starts_with("python") {
        return Ok(vec![
            first.to_string(),
            "-m".to_string(),
            "brigade".to_string(),
        ]);
    }
    if first_name == "node" {
        return Ok(vec![bin_brigade.to_string_lossy().into_owned()]);
    }
    if first_name == "env" {
        let mut out = vec![first.to_string()];
        for tok in parts {
            if tok == "-S" {
                out.push(tok.to_string());
                continue;
            }
            let name = Path::new(tok)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            if name.starts_with("python") {
                out.push(tok.to_string());
                out.push("-m".to_string());
                out.push("brigade".to_string());
                return Ok(out);
            }
            if name == "node" {
                return Ok(vec![bin_brigade.to_string_lossy().into_owned()]);
            }
            return Err(());
        }
    }
    Err(())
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

    let mut argv = resolve_python_serve_prefix(&runtime.bin_brigade)?;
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
    let wd = "/";
    Ok(format!(
        "# Generated by brigade hub connector install-service.\n\
         # Unit: {}\n\
         [Unit]\n\
         Description=Brigade {} MCP listener\n\
         After=network.target\n\n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={wd}\n\
         UnsetEnvironment=PYTHONPATH PYTHONSTARTUP PYTHONINSPECT\n\
         Environment=PYTHONSAFEPATH=1\n\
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

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_bytes(raw: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let crlf = find_bytes(rest, b"\r\n")?;
        let size_line = std::str::from_utf8(&rest[..crlf]).ok()?;
        let hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(hex, 16).ok()?;
        rest = &rest[crlf + 2..];
        if size == 0 {
            return Some(out);
        }
        if out.len().saturating_add(size) > max_bytes {
            return None;
        }
        if rest.len() < size + 2 || &rest[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

fn probe_loopback_http(bind: &str, method: &str, path: &str) -> (u16, Option<Value>) {
    const MAX_HEADER_BYTES: usize = 32_768;
    const MAX_BODY_BYTES: usize = 65_536;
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
    let req = if method == "POST" {
        format!(
            "POST {path} HTTP/1.0\r\nHost: {connect_host}:{port}\r\nUser-Agent: brigade-dot/1\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        )
    } else {
        format!(
            "{method} {path} HTTP/1.0\r\nHost: {connect_host}:{port}\r\nUser-Agent: brigade-dot/1\r\nConnection: close\r\n\r\n"
        )
    };
    if stream.write_all(req.as_bytes()).is_err() {
        return (0, None);
    }
    let mut raw = Vec::new();
    if stream
        .take((MAX_HEADER_BYTES + MAX_BODY_BYTES + 2) as u64)
        .read_to_end(&mut raw)
        .is_err()
    {
        return (0, None);
    }
    let (header_bytes, body_bytes) = match find_bytes(&raw, b"\r\n\r\n") {
        Some(idx) => (&raw[..idx], Some(&raw[idx + 4..])),
        None => (raw.as_slice(), None),
    };
    let headers = String::from_utf8_lossy(header_bytes);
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
    let body = match body_bytes {
        None => None,
        Some(b) if is_chunked => match decode_chunked_bytes(b, MAX_BODY_BYTES) {
            Some(decoded) => serde_json::from_slice::<Value>(&decoded).ok(),
            None => return (0, None),
        },
        Some(b) if b.len() > MAX_BODY_BYTES => return (0, None),
        Some(b) => serde_json::from_slice::<Value>(b).ok(),
    };
    (status, body)
}

fn check_hub_memory_mode(workspace: &Path) -> bool {
    let config_path = workspace.join(".brigade").join("memory-care.toml");
    let text = match fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        Err(_) => return false,
    };
    let trimmed = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let Ok(doc) = toml::from_str::<toml::Table>(trimmed) else {
        return false;
    };
    let Some(hub_table) = doc.get("hub").and_then(toml::Value::as_table) else {
        return false;
    };
    matches!(
        hub_table.get("mode").and_then(toml::Value::as_str),
        Some("read" | "sync")
    )
}

fn check_row(name: &str, ok: bool) -> Value {
    json!({
        "check": name,
        "status": if ok { "ok" } else { "fail" },
    })
}

fn has_local_markdown_cards(dir: &Path) -> Result<bool, ()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(()),
    };
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        let ft = entry.file_type().map_err(|_| ())?;
        let path = entry.path();
        if ft.is_symlink() {
            if path.extension().and_then(|s| s.to_str()) == Some("md") {
                return Ok(true);
            }
            continue;
        }
        if ft.is_dir() {
            if has_local_markdown_cards(&path)? {
                return Ok(true);
            }
        } else if ft.is_file() && path.extension().and_then(|s| s.to_str()) == Some("md") {
            return Ok(true);
        }
    }
    Ok(false)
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
    let mut checks = vec![json!({
        "check": "dependency",
        "status": "skipped",
        "reason": "python_runtime_checked_by_listener",
    })];
    let Ok((config, runtime)) = load_instance_config(target, pack_id) else {
        checks.push(check_row("config", false));
        return Ok(checks);
    };
    checks.push(check_row("config", true));

    let state_ok = if runtime.state_dir.exists() || runtime.state_dir.is_symlink() {
        verify_private_directory(&runtime.state_dir).is_ok()
    } else {
        !has_symlink_component(&runtime.state_dir)
            && runtime
                .state_dir
                .parent()
                .is_some_and(|p| verify_safe_ancestor_directory(p).is_ok())
    };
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
            require_credential_isolation(tf, Some(&runtime.hub_message_token_file), false).is_ok()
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
            checks.push(check_row(
                "hub-memory",
                check_hub_memory_mode(&runtime.workspace),
            ));
            let cards_dir = runtime.workspace.join("memory").join("cards");
            checks.push(check_row(
                "local-cards",
                matches!(has_local_markdown_cards(&cards_dir), Ok(false)),
            ));
        }
    } else {
        checks.push(json!({
            "check": "t3-fleet",
            "status": "skipped",
            "reason": "not_ported_in_rust_cli",
        }));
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

// ---------------------------------------------------------------------------
// hub connector serve (authenticated loopback MCP HTTP/1.1 listener)
// ---------------------------------------------------------------------------

const SERVE_MAX_HTTP_BYTES: usize = 32_768;
const SERVE_MAX_HEADERS: usize = 64;
const SERVE_MAX_HEADER_BYTES: usize = 16_384;
const SERVE_READ_TIMEOUT: Duration = Duration::from_secs(10);
const SERVE_AUTH_WINDOW: Duration = Duration::from_secs(60);
const SERVE_AUTH_MAX_FAILURES: usize = 10;

fn string_list_from_config(config: &Map<String, Value>, key: &str) -> Result<Vec<String>, ()> {
    match config.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item.as_str().ok_or(())?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(()),
    }
}

struct AuthCooldown {
    failures: Vec<std::time::Instant>,
    blocked_until: Option<std::time::Instant>,
}

impl AuthCooldown {
    fn new() -> Self {
        Self {
            failures: Vec::new(),
            blocked_until: None,
        }
    }

    fn record_failure(&mut self, now: std::time::Instant) -> u16 {
        if let Some(until) = self.blocked_until {
            if now < until {
                return 429;
            }
            self.blocked_until = None;
        }
        self.failures
            .retain(|&t| now.saturating_duration_since(t) < SERVE_AUTH_WINDOW);
        self.failures.push(now);
        if self.failures.len() >= SERVE_AUTH_MAX_FAILURES {
            self.blocked_until = Some(now + SERVE_AUTH_WINDOW);
            self.failures.clear();
        }
        401
    }
}

fn tool_class_for(name: &str) -> Option<&'static str> {
    match name {
        "handoff_write" => Some("memory_write"),
        "inbox_ack" | "inbox_reply" | "message_send" => Some("messaging"),
        "fleet_answer"
        | "fleet_approve"
        | "fleet_capacity"
        | "fleet_followup"
        | "fleet_interrupt"
        | "fleet_recent"
        | "fleet_report_session"
        | "fleet_status"
        | "fleet_submit"
        | "fleet_wait" => Some("dispatch"),
        "dot_t3_capabilities"
        | "duet_capabilities"
        | "fleet_cloud"
        | "fleet_digest"
        | "fleet_doctor"
        | "fleet_hub_policy"
        | "fleet_models"
        | "fleet_overview"
        | "fleet_policy"
        | "fleet_sessions"
        | "fleet_work_burn"
        | "fleet_work_list"
        | "fleet_work_next"
        | "fleet_work_show"
        | "inbox_list"
        | "memory_card"
        | "memory_search"
        | "message_status"
        | "skill_get"
        | "skill_search" => Some("read"),
        _ => None,
    }
}

fn effective_runtime_tools(profile: &Profile, runtime: &RuntimeSummary) -> Vec<&'static str> {
    let mut base: Vec<&'static str> = if profile.id == "cloud-agent" && runtime.messaging_enabled {
        vec![
            "handoff_write",
            "inbox_ack",
            "inbox_list",
            "inbox_reply",
            "memory_card",
            "memory_search",
            "message_send",
        ]
    } else if profile.id == "duet" && runtime.dispatch_enabled {
        let mut tools = DUET_TOOLS.to_vec();
        tools.extend_from_slice(DUET_DISPATCH_TOOLS);
        tools.sort_unstable();
        tools.dedup();
        tools
    } else {
        profile.tools.to_vec()
    };
    if let Some(ref grants) = runtime.tool_grants {
        base.retain(|name| {
            !grants.deny.contains(*name)
                && tool_class_for(name)
                    .map(|cls| grants.classes.contains(cls))
                    .unwrap_or(false)
        });
    }
    base
}

enum ListenerAuth {
    Token {
        token_file: PathBuf,
        hub_message_token_file: PathBuf,
    },
    Access {
        verifier: Arc<access_auth::AccessVerifier>,
        authorization_server: String,
        metadata_url: String,
        resource: String,
    },
}

struct ListenerConfig {
    profile: Profile,
    bind_host: String,
    bind_port: u16,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
    auth: ListenerAuth,
    allowed_tools: Vec<&'static str>,
}

fn run_serve(target: &Path, args: &HubConnectorServeArgs) -> CommandOutcome {
    let Ok(profile) = profile_for(&args.id) else {
        return refused();
    };
    if !matches!(profile.id, "cloud-agent" | "duet" | "dot") {
        return CommandOutcome::not_ported("hub connector serve");
    }
    let Ok((config, runtime)) = load_instance_config(target, &args.id) else {
        return refused();
    };
    if !isolated_from_neighbors(target, &runtime).unwrap_or(false) {
        return refused();
    }

    let bind_raw = args
        .bind
        .as_deref()
        .or_else(|| config.get("bind").and_then(Value::as_str))
        .unwrap_or(profile.default_bind);
    let Ok((bind_host, bind_port)) = parse_bind(bind_raw) else {
        return refused();
    };
    if !is_loopback(&bind_host) {
        return refused();
    }

    let hosts_raw = if !args.allowed_hosts.is_empty() {
        args.allowed_hosts.clone()
    } else {
        match string_list_from_config(&config, "allowed_hosts") {
            Ok(v) => v,
            Err(()) => return refused(),
        }
    };
    let origins_raw = if !args.allowed_origins.is_empty() {
        args.allowed_origins.clone()
    } else {
        match string_list_from_config(&config, "allowed_origins") {
            Ok(v) => v,
            Err(()) => return refused(),
        }
    };
    if !hosts_raw.iter().all(|h| valid_host(h)) || !origins_raw.iter().all(|o| valid_origin(o)) {
        return refused();
    }

    let listener_auth = match runtime.auth_mode.as_str() {
        "token" => {
            let Some(ref token_file) = runtime.auth_token_file else {
                return refused();
            };
            if require_credential_isolation(
                token_file,
                Some(&runtime.hub_message_token_file),
                false,
            )
            .is_err()
            {
                return refused();
            }
            if validate_listener_token_file(token_file).is_err() {
                return refused();
            }
            ListenerAuth::Token {
                token_file: token_file.clone(),
                hub_message_token_file: runtime.hub_message_token_file.clone(),
            }
        }
        "access" => {
            let (
                Some(team_domain),
                Some(issuer),
                Some(audience),
                Some(approved_email),
                Some(resource),
            ) = (
                runtime.auth_team_domain.clone(),
                runtime.auth_issuer.clone(),
                runtime.auth_audience.clone(),
                runtime.auth_approved_email.clone(),
                runtime.auth_resource.clone(),
            )
            else {
                return refused();
            };
            let jwks_url_override = match std::env::var("BRIGADE_CONNECTOR_JWKS_URL") {
                Ok(raw) if !raw.trim().is_empty() => {
                    let Some(validated) = access_auth::validate_loopback_jwks_override(raw.trim())
                    else {
                        return refused();
                    };
                    Some(validated)
                }
                _ => None,
            };
            let access_cfg = access_auth::AccessAuthConfig {
                team_domain,
                issuer,
                audience,
                approved_email,
                resource: resource.clone(),
                jwks_url_override,
            };
            let Some(authorization_server) = access_cfg.authorization_server() else {
                return refused();
            };
            let Some(metadata_url) = access_cfg.metadata_url() else {
                return refused();
            };
            ListenerAuth::Access {
                verifier: Arc::new(access_auth::AccessVerifier::new(access_cfg)),
                authorization_server,
                metadata_url,
                resource,
            }
        }
        _ => return refused(),
    };

    let listener = match std::net::TcpListener::bind((bind_host.as_str(), bind_port)) {
        Ok(l) => l,
        Err(_) => return refused(),
    };

    let allowed_tools = effective_runtime_tools(&profile, &runtime);
    let cfg = Arc::new(ListenerConfig {
        profile,
        bind_host,
        bind_port,
        allowed_hosts: hosts_raw,
        allowed_origins: origins_raw,
        auth: listener_auth,
        allowed_tools,
    });
    let cooldown = Arc::new(Mutex::new(AuthCooldown::new()));
    let active_conns = Arc::new(AtomicUsize::new(0));
    const SERVE_MAX_CONCURRENT_CONNS: usize = 32;

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= SERVE_MAX_CONCURRENT_CONNS {
            active_conns.fetch_sub(1, Ordering::AcqRel);
            drop(stream);
            continue;
        }
        let cfg_clone = Arc::clone(&cfg);
        let cooldown_clone = Arc::clone(&cooldown);
        let active_clone = Arc::clone(&active_conns);
        if std::thread::Builder::new()
            .name("hub-mcp-conn".to_string())
            .spawn(move || {
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(active_clone);
                handle_mcp_connection(&mut stream, &cfg_clone, &cooldown_clone);
            })
            .is_err()
        {
            active_conns.fetch_sub(1, Ordering::AcqRel);
        }
    }

    CommandOutcome::ok_empty()
}

fn send_json_response(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !body.is_empty() {
        let _ = stream.write_all(body);
    }
    let _ = stream.flush();
}

fn send_denied(stream: &mut TcpStream, status: u16) {
    send_json_response(stream, status, br#"{"error":"request_denied"}"#);
}

fn send_denied_with_www_auth(stream: &mut TcpStream, status: u16, metadata_url: Option<&str>) {
    if status == 401 {
        if let Some(meta) = metadata_url {
            let body = br#"{"error":"request_denied"}"#;
            let header = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nWWW-Authenticate: Bearer resource_metadata=\"{meta}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
            return;
        }
    }
    send_denied(stream, status);
}

fn send_jsonrpc_error(stream: &mut TcpStream, status: u16, id: Value, code: i64, message: &str) {
    let safe_id = match id {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.unsigned_abs() < (1u64 << 53) {
                    Value::Number(n)
                } else {
                    Value::Null
                }
            } else {
                Value::Null
            }
        }
        Value::String(s) if s.len() <= 128 => Value::String(s),
        _ => Value::Null,
    };
    let payload = json!({
        "jsonrpc": "2.0",
        "id": safe_id,
        "error": {
            "code": code,
            "message": message,
        }
    });
    let bytes =
        serde_json::to_vec(&payload).unwrap_or_else(|_| br#"{"error":"request_denied"}"#.to_vec());
    send_json_response(stream, status, &bytes);
}

fn allowed_transport_headers(headers: &[(String, String)], cfg: &ListenerConfig) -> bool {
    let hosts: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .collect();
    let origins: Vec<String> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("origin"))
        .map(|(_, v)| v.trim().to_string())
        .collect();
    if hosts.len() != 1 || origins.len() > 1 || !valid_host(&hosts[0]) {
        return false;
    }
    let mut allowed: std::collections::HashSet<String> = cfg
        .allowed_hosts
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let bind_host_lower = cfg.bind_host.to_ascii_lowercase();
    if bind_host_lower.contains(':') && !bind_host_lower.starts_with('[') {
        allowed.insert(format!("[{bind_host_lower}]:{}", cfg.bind_port));
    } else {
        allowed.insert(format!("{bind_host_lower}:{}", cfg.bind_port));
    }
    if is_loopback(&cfg.bind_host) {
        allowed.insert(format!("localhost:{}", cfg.bind_port));
        allowed.insert(format!("127.0.0.1:{}", cfg.bind_port));
        allowed.insert(format!("[::1]:{}", cfg.bind_port));
    }
    if !allowed.contains(&hosts[0]) {
        return false;
    }
    if let Some(origin) = origins.first() {
        if !cfg.allowed_origins.iter().any(|o| o == origin) {
            return false;
        }
    }
    true
}

fn verify_bearer_header(headers: &[(String, String)], expected: &[u8]) -> bool {
    let auths: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.trim())
        .collect();
    if auths.len() != 1 {
        return false;
    }
    let Some(rest) = auths[0].strip_prefix("Bearer ") else {
        return false;
    };
    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    constant_time_eq(rest.as_bytes(), expected)
}

fn handle_mcp_connection(
    stream: &mut TcpStream,
    cfg: &ListenerConfig,
    cooldown: &Mutex<AuthCooldown>,
) {
    let deadline = std::time::Instant::now() + SERVE_READ_TIMEOUT;
    let _ = stream.set_read_timeout(Some(SERVE_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(SERVE_READ_TIMEOUT));

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end: Option<usize> = None;

    while header_end.is_none() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            send_denied(stream, 408);
            return;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos);
                    break;
                }
                if raw.len() > SERVE_MAX_HEADER_BYTES {
                    send_denied(stream, 413);
                    return;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                send_denied(stream, 408);
                return;
            }
            Err(_) => return,
        }
    }

    let split = header_end.unwrap();
    let Ok(head_str) = std::str::from_utf8(&raw[..split]) else {
        send_denied(stream, 400);
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        send_denied(stream, 400);
        return;
    };
    let mut parts = request_line.split(' ');
    let (Some(method), Some(raw_target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        send_denied(stream, 400);
        return;
    };
    if !version.starts_with("HTTP/1.") {
        send_denied(stream, 400);
        return;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    for line in lines {
        if headers.len() >= SERVE_MAX_HEADERS {
            send_denied(stream, 400);
            return;
        }
        let Some((k, v)) = line.split_once(':') else {
            send_denied(stream, 400);
            return;
        };
        if k.is_empty()
            || k.bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            send_denied(stream, 400);
            return;
        }
        let key = k.to_string();
        let val = v.trim().to_string();
        if key.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                send_denied(stream, 400);
                return;
            }
            let Ok(len) = val.parse::<usize>() else {
                send_denied(stream, 400);
                return;
            };
            if content_length.is_some() {
                send_denied(stream, 400);
                return;
            }
            content_length = Some(len);
        } else if key.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        headers.push((key, val));
    }

    // Exact path/method gate matching Python _DotGate:
    // - In token mode, only POST /mcp is accepted.
    // - In access mode, GET /.well-known/oauth-protected-resource/mcp (unauthenticated metadata)
    //   and POST /mcp (authenticated via CF-Access-JWT-Assertion) are accepted.
    let is_metadata = matches!(&cfg.auth, ListenerAuth::Access { .. })
        && method == "GET"
        && raw_target == METADATA_PATH;
    if !is_metadata && (method != "POST" || raw_target != "/mcp") {
        send_denied(stream, 404);
        return;
    }
    if !allowed_transport_headers(&headers, cfg) {
        send_denied(stream, 403);
        return;
    }
    if is_metadata {
        if let ListenerAuth::Access {
            authorization_server,
            resource,
            ..
        } = &cfg.auth
        {
            let payload = json!({
                "authorization_servers": [authorization_server],
                "resource": resource,
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            send_json_response(stream, 200, &bytes);
        }
        return;
    }
    let now = std::time::Instant::now();
    let (authed, metadata_url) = match &cfg.auth {
        ListenerAuth::Token {
            token_file,
            hub_message_token_file,
        } => {
            // Re-read token file and re-verify credential isolation per request (matching token_auth.py).
            let live_token =
                if require_credential_isolation(token_file, Some(hub_message_token_file), false)
                    .is_ok()
                {
                    validate_listener_token_file(token_file).ok()
                } else {
                    None
                };
            let ok = live_token
                .as_deref()
                .map(|tok| verify_bearer_header(&headers, tok))
                .unwrap_or(false);
            (ok, None)
        }
        ListenerAuth::Access {
            verifier,
            metadata_url,
            ..
        } => (
            verifier.verify_headers(&headers).is_ok(),
            Some(metadata_url.as_str()),
        ),
    };
    if !authed {
        let status = match cooldown.lock() {
            Ok(mut guard) => guard.record_failure(now),
            Err(poisoned) => poisoned.into_inner().record_failure(now),
        };
        send_denied_with_www_auth(stream, status, metadata_url);
        return;
    }

    if has_transfer_encoding {
        send_denied(stream, 400);
        return;
    }
    let expected_len = content_length.unwrap_or(0);
    if expected_len > SERVE_MAX_HTTP_BYTES {
        send_denied(stream, 413);
        return;
    }

    let mut body = raw[split + 4..].to_vec();
    if body.len() > SERVE_MAX_HTTP_BYTES {
        send_denied(stream, 413);
        return;
    }
    while body.len() < expected_len {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            send_denied(stream, 408);
            return;
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let to_read = (expected_len - body.len()).min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => {
                send_denied(stream, 400);
                return;
            }
            Ok(n) => {
                if body.len().saturating_add(n) > SERVE_MAX_HTTP_BYTES {
                    send_denied(stream, 413);
                    return;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                send_denied(stream, 408);
                return;
            }
            Err(_) => {
                send_denied(stream, 400);
                return;
            }
        }
    }
    body.truncate(expected_len);

    let Ok(req_val) = serde_json::from_slice::<Value>(&body) else {
        send_denied(stream, 400);
        return;
    };
    let Some(req_obj) = req_val.as_object() else {
        send_denied(stream, 400);
        return;
    };
    let Some(rpc_method) = req_obj.get("method").and_then(Value::as_str) else {
        send_denied(stream, 400);
        return;
    };
    let req_id = req_obj.get("id").cloned().unwrap_or(Value::Null);

    match rpc_method {
        "initialize" => {
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": cfg.profile.id,
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            });
            let bytes = serde_json::to_vec(&resp).unwrap_or_default();
            send_json_response(stream, 200, &bytes);
        }
        "notifications/initialized" => {
            send_json_response(stream, 202, b"");
        }
        "ping" => {
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {}
            });
            let bytes = serde_json::to_vec(&resp).unwrap_or_default();
            send_json_response(stream, 200, &bytes);
        }
        "tools/list" => {
            let tools: Vec<Value> = cfg
                .allowed_tools
                .iter()
                .map(|name| {
                    json!({
                        "name": name,
                        "description": format!("{} connector tool '{}'", cfg.profile.label, name),
                        "inputSchema": {
                            "type": "object",
                            "properties": {},
                        }
                    })
                })
                .collect();
            let resp = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": tools
                }
            });
            let bytes = serde_json::to_vec(&resp).unwrap_or_default();
            send_json_response(stream, 200, &bytes);
        }
        "tools/call" => {
            let Some(params) = req_obj.get("params").and_then(Value::as_object) else {
                send_denied(stream, 400);
                return;
            };
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                send_jsonrpc_error(
                    stream,
                    400,
                    req_id,
                    -32602,
                    "invalid arguments: missing tool name",
                );
                return;
            };
            if !cfg.allowed_tools.contains(&tool_name) {
                send_jsonrpc_error(stream, 400, req_id, -32602, "tool_not_permitted");
                return;
            }
            if let Some(args_val) = params.get("arguments") {
                if !args_val.is_object() {
                    send_jsonrpc_error(
                        stream,
                        400,
                        req_id,
                        -32602,
                        "invalid arguments: arguments must be an object",
                    );
                    return;
                }
            }
            send_jsonrpc_error(
                stream,
                200,
                req_id,
                -32601,
                "tool execution not ported in Rust connector listener",
            );
        }
        _ => {
            send_jsonrpc_error(stream, 200, req_id, -32601, "method not found");
        }
    }
}
