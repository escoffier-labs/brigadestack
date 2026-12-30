//! User-global immutable update state schema v1 and exclusive PID lock.
//!
//! Mirrors `src/brigade/update_cmd.py` state and lock logic.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(not(target_os = "linux"))]
use std::process::Command;

use serde_json::{Value, json};

use crate::commands::json_pretty;
use crate::commands::setup::paths::{is_git_sha, is_sha256};
use crate::commands::setup::state::{is_valid_iso_datetime, write_bytes_atomic};

use super::release::{MANIFEST_ASSET, RENAMED_REPOSITORY, REPOSITORY, is_release_url, parse_tag};

pub const STATE_SCHEMA_VERSION: u64 = 1;

const STATE_KEYS: &[&str] = &[
    "channel",
    "cli_coordinate",
    "component_manifest_sha256",
    "component_manifest_url",
    "component_release_id",
    "component_tag",
    "component_target_commit",
    "owner",
    "schema_version",
    "updated_at",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateState {
    pub schema_version: u64,
    pub channel: String,
    pub owner: String,
    pub cli_coordinate: String,
    pub component_release_id: u64,
    pub component_tag: String,
    pub component_target_commit: String,
    pub component_manifest_url: String,
    pub component_manifest_sha256: String,
    pub updated_at: String,
}

fn non_empty_str(val: Option<&Value>) -> Option<String> {
    let s = val?.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

pub fn load_update_state(path: &Path) -> Option<UpdateState> {
    let raw = fs::read_to_string(path).ok()?;
    let payload: Value = serde_json::from_str(&raw).ok()?;
    let obj = payload.as_object()?;
    if obj.len() != STATE_KEYS.len() || !STATE_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return None;
    }
    let schema_version = obj.get("schema_version")?.as_u64()?;
    if schema_version != STATE_SCHEMA_VERSION {
        return None;
    }
    let channel = non_empty_str(obj.get("channel"))?;
    if channel != "stable" && channel != "beta" {
        return None;
    }
    let owner = non_empty_str(obj.get("owner"))?;
    let cli_coordinate = non_empty_str(obj.get("cli_coordinate"))?;
    let component_release_id = obj.get("component_release_id")?.as_u64()?;
    let component_tag = non_empty_str(obj.get("component_tag"))?;
    let component_target_commit = non_empty_str(obj.get("component_target_commit"))?;
    let component_manifest_url = non_empty_str(obj.get("component_manifest_url"))?;
    let component_manifest_sha256 = non_empty_str(obj.get("component_manifest_sha256"))?;
    let updated_at = non_empty_str(obj.get("updated_at"))?;

    if !is_sha256(&component_manifest_sha256) || !is_git_sha(&component_target_commit) {
        return None;
    }
    parse_tag(&component_tag)?;
    if !is_release_url(&component_manifest_url, &component_tag, MANIFEST_ASSET) {
        return None;
    }
    if !is_valid_iso_datetime(&updated_at) {
        return None;
    }
    Some(UpdateState {
        schema_version,
        channel,
        owner,
        cli_coordinate,
        component_release_id,
        component_tag,
        component_target_commit,
        component_manifest_url,
        component_manifest_sha256,
        updated_at,
    })
}

pub fn write_update_state(path: &Path, state: &UpdateState) -> Result<(), String> {
    if state.schema_version != STATE_SCHEMA_VERSION {
        return Err("unsupported update state schema".to_string());
    }
    let val = json!({
        "channel": state.channel,
        "cli_coordinate": state.cli_coordinate,
        "component_manifest_sha256": state.component_manifest_sha256,
        "component_manifest_url": state.component_manifest_url,
        "component_release_id": state.component_release_id,
        "component_tag": state.component_tag,
        "component_target_commit": state.component_target_commit,
        "owner": state.owner,
        "schema_version": state.schema_version,
        "updated_at": state.updated_at,
    });
    let mut rendered = json_pretty(&val);
    rendered.push('\n');
    write_bytes_atomic(path, rendered.as_bytes())
}

pub fn ensure_channel_ownership(
    state: Option<&UpdateState>,
    channel: &str,
    switch_channel: bool,
) -> Result<(), String> {
    if let Some(st) = state {
        if st.channel != channel && !switch_channel {
            return Err(format!(
                "update state is owned by '{}'; pass --switch-channel to transfer ownership to '{channel}'",
                st.channel
            ));
        }
    }
    Ok(())
}

pub fn canonical_release_url(url: &str) -> String {
    url.replacen(
        &format!("/{RENAMED_REPOSITORY}/releases/"),
        &format!("/{REPOSITORY}/releases/"),
        1,
    )
}

pub fn same_coordinates(left: &UpdateState, right: &UpdateState) -> bool {
    left.channel == right.channel
        && left.owner == right.owner
        && left.cli_coordinate == right.cli_coordinate
        && left.component_release_id == right.component_release_id
        && left.component_tag == right.component_tag
        && left.component_target_commit == right.component_target_commit
        && canonical_release_url(&left.component_manifest_url)
            == canonical_release_url(&right.component_manifest_url)
        && left.component_manifest_sha256 == right.component_manifest_sha256
}

pub fn default_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .output()
            .is_ok_and(|out| {
                if out.status.success() {
                    return true;
                }
                let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                stderr.contains("not permitted") || stderr.contains("eperm")
            })
    }
    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .is_ok_and(|out| {
                let text = String::from_utf8_lossy(&out.stdout);
                text.contains(&pid.to_string())
            })
    }
}

fn read_lock_pid(path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let pid = val.as_object()?.get("pid")?.as_u64()?;
    if pid > 0 && pid <= u32::MAX as u64 {
        Some(pid as u32)
    } else {
        None
    }
}

pub struct UpdateLock {
    path: PathBuf,
}

impl UpdateLock {
    pub fn acquire(path: &Path, pid_alive: &dyn Fn(u32) -> bool) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!("failed to create lock directory {}: {e}", parent.display())
            })?;
        }
        let meta_name = format!(
            "{}.reclaim",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("update.lock")
        );
        let meta_lock_path = path.with_file_name(meta_name);
        let _reclaim_guard = brigade_memory::fsio::FileLock::acquire(
            &meta_lock_path,
            std::time::Duration::from_secs(5),
        )
        .map_err(|_| format!("another brigade update owns lock {}", path.display()))?;

        for attempt in 0..2 {
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(path) {
                Ok(mut file) => {
                    let payload = json!({
                        "pid": std::process::id(),
                        "created_at": brigade_memory::pytime::utc_now_iso_z(),
                    });
                    let _ = file.write_all(payload.to_string().as_bytes());
                    let _ = file.sync_all();
                    return Ok(Self {
                        path: path.to_path_buf(),
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    if attempt == 0 {
                        if let Some(stale_pid) = read_lock_pid(path) {
                            if !pid_alive(stale_pid) {
                                fs::remove_file(path).map_err(|_| {
                                    format!("another brigade update owns lock {}", path.display())
                                })?;
                                continue;
                            }
                        }
                    }
                    return Err(format!(
                        "another brigade update owns lock {}",
                        path.display()
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "failed to acquire update lock {}: {err}",
                        path.display()
                    ));
                }
            }
        }
        Err(format!(
            "another brigade update owns lock {}",
            path.display()
        ))
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
