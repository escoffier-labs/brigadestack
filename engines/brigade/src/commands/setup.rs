//! `brigade setup` — install, verify, repair, and roll back pinned native Brigade components.
//!
//! Mirrors `src/brigade/cli/setup.py` and `src/brigade/component_install.py`.

pub mod manifest;
pub mod paths;
pub mod pins;
pub mod smoke;
pub mod state;
pub mod transport;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};

use crate::CommandOutcome;
use crate::commands::expand_user;
use crate::commands::update::release::{
    ResolvedRelease, cache_manifest, parse_tag, resolve_release, validate_release_manifest_bytes,
};
use crate::commands::update::state::{
    STATE_SCHEMA_VERSION, UpdateState, load_update_state, write_update_state,
};

use self::manifest::{
    ComponentAsset, ComponentManifest, KNOWN_COMPONENT_IDS, OPT_IN_COMPONENT_IDS,
    published_component_ids, release_version_tuple, resolve_asset,
};
use self::paths::{
    cache_root, cached_asset_path, current_env, data_root, installed_previous_state_path,
    installed_state_path, is_sha256, managed_executable_path, update_state_path,
    verified_manifest_path,
};
use self::pins::{MIN_EVIDENCE_ACK_RELEASE, find_manifest_pin_by_tag};
use self::smoke::{SmokeRunner, SystemSmokeRunner, run_post_install_smoke};
use self::state::{
    InstalledComponentRecord, InstalledState, load_installed_state, should_rotate_previous,
    write_installed_state,
};
use self::transport::{DefaultCurlTransport, HttpTransport, RedirectPolicy};

const SETUP_ACTIONS: &[&str] = &["verify-cache", "download", "materialize", "smoke"];
const DOWNLOAD_TIMEOUT_SECS: u64 = 30;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ManifestSource {
    Auto,
    Standalone,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum OptInComponent {
    #[value(name = "brigade-hub")]
    BrigadeHub,
}

impl OptInComponent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BrigadeHub => "brigade-hub",
        }
    }
}

#[derive(Debug, Args)]
pub struct SetupArgs {
    /// Report planned actions without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Use verified cache only; fail if missing.
    #[arg(long)]
    pub offline: bool,
    /// Restore the previous installed manifest.
    #[arg(long)]
    pub rollback: bool,
    /// Use this already verified immutable component manifest.
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    #[arg(long, value_name = "VERSION", hide = true)]
    pub allow_compatible_stable_manifest: Option<String>,
    /// Select exact release metadata, or the one-release standalone compatibility manifest.
    #[arg(long, value_enum, default_value_t = ManifestSource::Auto)]
    pub manifest_source: ManifestSource,
    /// Also install this optional component (repeatable). Hub hosts use brigade-hub.
    #[arg(long = "component", value_enum)]
    pub components: Vec<OptInComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupRoots {
    pub data_root: String,
    pub cache_root: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupPlanAction {
    pub component_id: String,
    pub action: &'static str,
    pub cache_path: String,
    pub managed_path: String,
    pub asset_name: String,
    pub byte_size: u64,
    pub sha256: String,
    pub download_url: String,
    pub component_revision: String,
}

pub fn resolve_roots(
    env: &BTreeMap<String, String>,
    system: Option<&str>,
) -> Result<SetupRoots, String> {
    Ok(SetupRoots {
        data_root: data_root(env, system)?,
        cache_root: cache_root(env, system)?,
    })
}

pub fn setup_opt_in(requested: &[String], installed: Option<&InstalledState>) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = requested.iter().cloned().collect();
    if let Some(st) = installed {
        for cid in st.components.keys() {
            if OPT_IN_COMPONENT_IDS.contains(&cid.as_str()) {
                set.insert(cid.clone());
            }
        }
    }
    set
}

pub fn build_setup_plan(
    manifest: &ComponentManifest,
    platform: &str,
    roots: &SetupRoots,
    opt_in: &BTreeSet<String>,
) -> Result<Vec<SetupPlanAction>, String> {
    let published = published_component_ids(manifest);
    for cid in opt_in {
        if !OPT_IN_COMPONENT_IDS.contains(&cid.as_str()) {
            let optional = OPT_IN_COMPONENT_IDS.join(", ");
            return Err(format!(
                "unknown optional component '{cid}'; optional components: {optional}"
            ));
        }
        if !published.iter().any(|p| p == cid) {
            return Err(format!(
                "component '{cid}' is not published in manifest {}; install a Brigade release that ships it",
                manifest.manifest_revision
            ));
        }
    }

    let mut plan = Vec::new();
    for cid in &published {
        if OPT_IN_COMPONENT_IDS.contains(&cid.as_str()) && !opt_in.contains(cid) {
            continue;
        }
        let asset = resolve_asset(manifest, cid, platform)?;
        let component = &manifest.components[cid];
        let cache_p = cached_asset_path(&roots.cache_root, &asset.sha256, &asset.asset_name)?;
        let managed_p = managed_executable_path(&roots.data_root, &component.executable);
        for &action in SETUP_ACTIONS {
            plan.push(SetupPlanAction {
                component_id: cid.clone(),
                action,
                cache_path: cache_p.clone(),
                managed_path: managed_p.clone(),
                asset_name: asset.asset_name.clone(),
                byte_size: asset.byte_size,
                sha256: asset.sha256.clone(),
                download_url: asset.download_url.clone(),
                component_revision: component.component_revision.clone(),
            });
        }
    }
    Ok(plan)
}

fn render_setup_dry_run(
    running_version: &str,
    manifest: &ComponentManifest,
    platform: &str,
    plan: &[SetupPlanAction],
) -> String {
    let mut lines = vec![
        "component setup dry-run".to_string(),
        format!("brigade_version: {running_version}"),
        format!("manifest_revision: {}", manifest.manifest_revision),
        format!("platform: {platform}"),
    ];
    let mut current: Option<&str> = None;
    for entry in plan {
        if current != Some(entry.component_id.as_str()) {
            current = Some(entry.component_id.as_str());
            lines.push(String::new());
            lines.push(format!("component: {}", entry.component_id));
            lines.push(format!("component_revision: {}", entry.component_revision));
            lines.push(format!("asset_name: {}", entry.asset_name));
            lines.push(format!("byte_size: {}", entry.byte_size));
            lines.push(format!("sha256: {}", entry.sha256));
            lines.push(format!("download_url: {}", entry.download_url));
            lines.push(format!("cache_path: {}", entry.cache_path));
            lines.push(format!("managed_path: {}", entry.managed_path));
            lines.push("actions:".to_string());
        }
        lines.push(format!("  - {}", entry.action));
    }
    lines.join("\n")
}

pub fn verify_cached_asset(path: &Path, byte_size: u64, sha256: &str) -> Result<(), String> {
    if byte_size == 0 {
        return Err(format!(
            "byte_size must be a positive integer, got {byte_size}"
        ));
    }
    if !is_sha256(sha256) {
        return Err(format!(
            "sha256 must be 64 lowercase hex characters, got '{sha256}'"
        ));
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|_| format!("cached asset missing: {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("cached asset missing: {}", path.display()));
    }
    if meta.len() != byte_size {
        return Err(format!(
            "byte_size mismatch for {}: expected {byte_size}, got {}",
            path.display(),
            meta.len()
        ));
    }
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read cached asset {}: {e}", path.display()))?;
    if bytes.len() as u64 != byte_size {
        return Err(format!(
            "byte_size mismatch for {}: expected {byte_size}, got {}",
            path.display(),
            bytes.len()
        ));
    }
    let actual_sha = brigade_verify_engine::sha256_hex(&bytes);
    if actual_sha != sha256 {
        return Err(format!(
            "sha256 mismatch for {}: expected {sha256}, got {actual_sha}",
            path.display()
        ));
    }
    Ok(())
}

pub fn managed_executable_is_ready(path: &Path, byte_size: u64, sha256: &str) -> bool {
    if verify_cached_asset(path, byte_size, sha256).is_err() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        true
    }
}

pub fn fetch_asset_to_cache(
    asset: &ComponentAsset,
    cache_path: &Path,
    offline: bool,
    http: &dyn HttpTransport,
) -> Result<PathBuf, String> {
    if asset.byte_size == 0 || !is_sha256(&asset.sha256) {
        return Err("invalid asset digest or byte_size".to_string());
    }
    if verify_cached_asset(cache_path, asset.byte_size, &asset.sha256).is_ok() {
        return Ok(cache_path.to_path_buf());
    }
    if offline {
        return Err(format!(
            "offline: verified cache required at {}",
            cache_path.display()
        ));
    }

    let policy = RedirectPolicy::GitHubReleaseAsset {
        original: asset.download_url.clone(),
        allow_github_web: true,
    };
    let bytes = http
        .get_bytes(
            &asset.download_url,
            &[],
            None,
            Some(asset.byte_size),
            DOWNLOAD_TIMEOUT_SECS,
            &policy,
        )
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != asset.byte_size {
        return Err(format!(
            "byte_size mismatch for {}: expected {}, got {}",
            asset.download_url,
            asset.byte_size,
            bytes.len()
        ));
    }
    let actual_sha = brigade_verify_engine::sha256_hex(&bytes);
    if actual_sha != asset.sha256 {
        return Err(format!(
            "sha256 mismatch for {}: expected {}, got {actual_sha}",
            asset.download_url, asset.sha256
        ));
    }
    state::write_bytes_atomic(cache_path, &bytes)?;
    verify_cached_asset(cache_path, asset.byte_size, &asset.sha256)?;
    Ok(cache_path.to_path_buf())
}

pub fn materialize_executable(cache_path: &Path, managed_path: &Path) -> Result<(), String> {
    if !cache_path.is_file() {
        return Err(format!("cache asset missing: {}", cache_path.display()));
    }
    let parent = managed_path
        .parent()
        .ok_or_else(|| format!("invalid managed path: {}", managed_path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let bytes = fs::read(cache_path)
        .map_err(|e| format!("failed to read cache asset {}: {e}", cache_path.display()))?;
    let name = managed_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("bin");
    let pid = std::process::id();
    let mut attempt = 0u64;
    let tmp_path = loop {
        let candidate = parent.join(format!(".{name}.{pid}.{attempt}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&candidate);
                    return Err(format!(
                        "failed to materialize {}: {e}",
                        managed_path.display()
                    ));
                }
                break candidate;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => {
                return Err(format!(
                    "failed to create staging file for {}: {e}",
                    managed_path.display()
                ));
            }
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("failed to chmod {}: {e}", managed_path.display()));
        }
    }
    if let Err(e) = fs::rename(&tmp_path, managed_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to replace {}: {e}", managed_path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct FileSnapshot {
    path: PathBuf,
    kind: SnapshotKind,
}

#[derive(Debug, Clone)]
enum SnapshotKind {
    Absent,
    Symlink(PathBuf),
    File {
        content: Vec<u8>,
        #[cfg(unix)]
        mode: u32,
    },
}

fn snapshot_paths(paths: &[PathBuf]) -> Result<Vec<FileSnapshot>, String> {
    let mut seen = BTreeSet::new();
    let mut snapshots = Vec::new();
    for path in paths {
        if !seen.insert(path.clone()) {
            continue;
        }
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                snapshots.push(FileSnapshot {
                    path: path.clone(),
                    kind: SnapshotKind::Absent,
                });
            }
            Err(e) => {
                return Err(format!("failed to inspect {}: {e}", path.display()));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(path)
                        .map_err(|e| format!("failed to read symlink {}: {e}", path.display()))?;
                    snapshots.push(FileSnapshot {
                        path: path.clone(),
                        kind: SnapshotKind::Symlink(target),
                    });
                } else if meta.is_file() {
                    let content = fs::read(path)
                        .map_err(|e| format!("failed to snapshot {}: {e}", path.display()))?;
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        meta.permissions().mode()
                    };
                    snapshots.push(FileSnapshot {
                        path: path.clone(),
                        kind: SnapshotKind::File {
                            content,
                            #[cfg(unix)]
                            mode,
                        },
                    });
                } else {
                    snapshots.push(FileSnapshot {
                        path: path.clone(),
                        kind: SnapshotKind::Absent,
                    });
                }
            }
        }
    }
    Ok(snapshots)
}

fn restore_symlink_atomically(path: &Path, target: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() && fs::read_link(path).ok().as_deref() == Some(target) {
            return Ok(());
        }
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("invalid symlink path: {}", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("link");
    let tmp = parent.join(format!(".{name}.{}.restore.link", std::process::id()));
    let _ = fs::remove_file(&tmp);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &tmp)
            .map_err(|e| format!("failed to create symlink {}: {e}", tmp.display()))?;
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, &tmp)
            .map_err(|e| format!("failed to create symlink {}: {e}", tmp.display()))?;
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to replace symlink {}: {e}", path.display()));
    }
    Ok(())
}

fn restore_snapshots(snapshots: &[FileSnapshot]) -> Result<(), String> {
    let mut errors = Vec::new();
    for snap in snapshots {
        let res: Result<(), String> = match &snap.kind {
            SnapshotKind::Absent => match fs::remove_file(&snap.path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed to remove {}: {e}", snap.path.display())),
            },
            SnapshotKind::Symlink(target) => restore_symlink_atomically(&snap.path, target),
            SnapshotKind::File {
                content,
                #[cfg(unix)]
                mode,
            } => {
                #[cfg(unix)]
                {
                    state::write_bytes_atomic_with_mode(&snap.path, content, Some(*mode))
                }
                #[cfg(not(unix))]
                {
                    state::write_bytes_atomic_with_mode(&snap.path, content)
                }
            }
        };
        if let Err(e) = res {
            errors.push(format!("{}: {e}", snap.path.display()));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" | "))
    }
}

fn managed_binary_belongs_to_transaction(path: &Path, record: &InstalledComponentRecord) -> bool {
    if Path::new(&record.executable) != path {
        return false;
    }
    verify_cached_asset(path, record.byte_size, &record.sha256).is_ok()
}

fn remove_transaction_managed_binaries(
    data_root_path: &str,
    current: &InstalledState,
    remove_ids: &[String],
) -> Result<(), String> {
    for cid in remove_ids {
        let Some(record) = current.components.get(cid) else {
            continue;
        };
        let managed = PathBuf::from(managed_executable_path(data_root_path, cid));
        if managed_binary_belongs_to_transaction(&managed, record) {
            fs::remove_file(&managed)
                .map_err(|e| format!("failed to remove {}: {e}", managed.display()))?;
        }
    }
    Ok(())
}

fn load_rollback_state(path: &Path, label: &str, platform: &str) -> Result<InstalledState, String> {
    if !path.is_file() {
        return Err(format!(
            "{label} installed state missing: {}",
            path.display()
        ));
    }
    let Some(st) = load_installed_state(path) else {
        return Err(format!(
            "invalid {label} installed state: {}",
            path.display()
        ));
    };
    if st.platform != platform {
        return Err(format!(
            "{label} installed state platform '{}' does not match host '{platform}'",
            st.platform
        ));
    }
    Ok(st)
}

fn ordered_component_ids(state: &InstalledState) -> Vec<String> {
    KNOWN_COMPONENT_IDS
        .iter()
        .filter(|&&cid| state.components.contains_key(cid))
        .map(|&cid| cid.to_string())
        .collect()
}

fn run_rollback(
    roots: &SetupRoots,
    platform: &str,
    runner: &dyn SmokeRunner,
) -> Result<(), String> {
    let current_path = PathBuf::from(installed_state_path(&roots.data_root));
    let previous_path = PathBuf::from(installed_previous_state_path(&roots.data_root));
    let current = load_rollback_state(&current_path, "current", platform)?;
    let previous = load_rollback_state(&previous_path, "previous", platform)?;

    if previous.components.is_empty()
        || !previous
            .components
            .keys()
            .all(|cid| KNOWN_COMPONENT_IDS.contains(&cid.as_str()))
    {
        return Err(
            "previous installed state lists unknown or no components; cannot roll back".to_string(),
        );
    }
    if current.components.is_empty()
        || !current
            .components
            .keys()
            .all(|cid| KNOWN_COMPONENT_IDS.contains(&cid.as_str()))
    {
        return Err(
            "current installed state lists unknown or no components; cannot roll back".to_string(),
        );
    }

    let restore_ids = ordered_component_ids(&previous);
    let remove_ids: Vec<String> = current
        .components
        .keys()
        .filter(|cid| !previous.components.contains_key(*cid))
        .cloned()
        .collect();

    let mut cache_paths = BTreeMap::new();
    for cid in &restore_ids {
        let rec = &previous.components[cid];
        let cp = PathBuf::from(
            cached_asset_path(&roots.cache_root, &rec.sha256, &rec.asset_name)
                .map_err(|e| format!("invalid previous installed cache path for {cid}: {e}"))?,
        );
        verify_cached_asset(&cp, rec.byte_size, &rec.sha256)?;
        cache_paths.insert(cid.clone(), cp);
    }

    let managed_paths: BTreeMap<String, PathBuf> = restore_ids
        .iter()
        .map(|cid| {
            (
                cid.clone(),
                PathBuf::from(managed_executable_path(&roots.data_root, cid)),
            )
        })
        .collect();
    let mut to_snapshot: Vec<PathBuf> = managed_paths.values().cloned().collect();
    for cid in &remove_ids {
        to_snapshot.push(PathBuf::from(managed_executable_path(
            &roots.data_root,
            cid,
        )));
    }
    to_snapshot.push(current_path.clone());
    to_snapshot.push(previous_path.clone());
    let snapshots = snapshot_paths(&to_snapshot)?;

    let tx_res: Result<(), String> = (|| {
        for cid in &restore_ids {
            materialize_executable(&cache_paths[cid], &managed_paths[cid])?;
        }
        for cid in &restore_ids {
            let rec = &previous.components[cid];
            verify_cached_asset(&managed_paths[cid], rec.byte_size, &rec.sha256)?;
        }
        run_post_install_smoke(&managed_paths, &restore_ids, runner)?;
        remove_transaction_managed_binaries(&roots.data_root, &current, &remove_ids)?;
        write_installed_state(&current_path, &previous)?;
        write_installed_state(&previous_path, &current)?;
        Ok(())
    })();

    if let Err(err) = tx_res {
        if let Err(restore_err) = restore_snapshots(&snapshots) {
            return Err(format!(
                "{err}; failed to restore rollback transaction: {restore_err}"
            ));
        }
        return Err(err);
    }
    Ok(())
}

fn authenticate_release_manifest(
    content: &[u8],
    tag: &str,
    offline: bool,
    http: &dyn HttpTransport,
) -> Result<ResolvedRelease, String> {
    let Some(version) = parse_tag(tag) else {
        return Err(format!("invalid stable manifest tag '{tag}'"));
    };
    let actual_sha = brigade_verify_engine::sha256_hex(content);
    if let Some((_rev, commit, digest)) = find_manifest_pin_by_tag(tag) {
        if actual_sha != digest {
            return Err(format!(
                "manifest for {tag} does not match the package-pinned SHA-256 digest"
            ));
        }
        return Ok(ResolvedRelease {
            release_id: 0,
            tag: tag.to_string(),
            version,
            target_commit: commit.to_string(),
            manifest_url: String::new(),
            manifest_size: content.len() as u64,
            manifest_sha256: digest.to_string(),
            manifest_bytes: content.to_vec(),
        });
    }
    if offline {
        return Err(format!(
            "network access is needed to authenticate the manifest for {tag}"
        ));
    }
    resolve_release(http, false, Some(tag), None, Some(content.to_vec()))
}

fn check_saved_beta_pin(
    roots: &SetupRoots,
    manifest: &ComponentManifest,
    running_version: &str,
) -> Result<(), String> {
    let pin_path = update_state_path(&roots.data_root);
    let running = release_version_tuple(running_version).ok_or_else(|| {
        format!(
            "cannot parse running Brigade version '{running_version}' for saved pin in {pin_path}"
        )
    })?;
    let pin = release_version_tuple(&manifest.brigade_version).ok_or_else(|| {
        format!(
            "invalid beta engine release version: {}",
            manifest.brigade_version
        )
    })?;
    let importer_floor = release_version_tuple(MIN_EVIDENCE_ACK_RELEASE).ok_or_else(|| {
        format!("invalid evidence acknowledgement release '{MIN_EVIDENCE_ACK_RELEASE}'")
    })?;
    let mut minimum = if running >= importer_floor {
        importer_floor
    } else {
        vec![0, 0, 0]
    };
    let mut reason =
        format!("the receipt importer requires engines from v{MIN_EVIDENCE_ACK_RELEASE} or newer");
    let installed = load_installed_state(Path::new(&installed_state_path(&roots.data_root)));
    if let Some(ref inst) = installed {
        let inst_tag = inst.manifest_revision.split('+').next().unwrap_or("");
        let inst_ver_str = if inst_tag.starts_with('v') {
            inst_tag
        } else {
            inst.brigade_version.as_str()
        };
        if let Some(inst_ver) = release_version_tuple(inst_ver_str) {
            let max_floor = if minimum > pin {
                minimum.clone()
            } else {
                pin.clone()
            };
            if inst_ver > max_floor {
                for (cid, rec) in &inst.components {
                    let managed = PathBuf::from(managed_executable_path(&roots.data_root, cid));
                    if managed_executable_is_ready(&managed, rec.byte_size, &rec.sha256) {
                        minimum = inst_ver;
                        reason = format!(
                            "verified managed engines from {inst_ver_str} are already installed"
                        );
                        break;
                    }
                }
            }
        }
    }
    if pin < minimum {
        return Err(format!(
            "saved beta pin v{} in {pin_path} refused: {reason}",
            manifest.brigade_version
        ));
    }
    Ok(())
}

fn load_verified_exact_release_manifest(
    roots: &SetupRoots,
    running_version: &str,
    offline: bool,
    allow_cache_repair: bool,
    authenticate_for_setup: bool,
    http: &dyn HttpTransport,
) -> Result<Option<(ComponentManifest, PathBuf)>, String> {
    let st_path = PathBuf::from(update_state_path(&roots.data_root));
    let Some(state) = load_update_state(&st_path) else {
        return Ok(None);
    };
    let (compatible, release_version) = if state.channel == "stable" {
        if state.component_tag != format!("v{running_version}") {
            return Ok(None);
        }
        (false, running_version.to_string())
    } else if state.channel == "beta" {
        let Some(ver) = parse_tag(&state.component_tag) else {
            return Ok(None);
        };
        (true, ver)
    } else {
        return Ok(None);
    };

    let cached = PathBuf::from(verified_manifest_path(
        &roots.cache_root,
        &state.component_manifest_sha256,
    )?);
    let tolerate_repair = allow_cache_repair && state.channel == "stable";

    if !cached.is_file() {
        if tolerate_repair {
            return Ok(None);
        }
        return Err(format!(
            "cached exact-release manifest is missing: {}",
            cached.display()
        ));
    }
    let cached_bytes = match fs::read(&cached) {
        Ok(b) => b,
        Err(e) => {
            if tolerate_repair {
                let _ = fs::remove_file(&cached);
                return Ok(None);
            }
            return Err(format!("cached exact-release manifest cannot be read: {e}"));
        }
    };
    if brigade_verify_engine::sha256_hex(&cached_bytes) != state.component_manifest_sha256 {
        if tolerate_repair {
            let _ = fs::remove_file(&cached);
            return Ok(None);
        }
        return Err("cached exact-release manifest digest does not match update state".to_string());
    }

    let mut release = ResolvedRelease {
        release_id: state.component_release_id,
        tag: state.component_tag.clone(),
        version: release_version,
        target_commit: state.component_target_commit.clone(),
        manifest_url: state.component_manifest_url.clone(),
        manifest_size: cached_bytes.len() as u64,
        manifest_sha256: state.component_manifest_sha256.clone(),
        manifest_bytes: cached_bytes.clone(),
    };
    if authenticate_for_setup {
        release =
            authenticate_release_manifest(&cached_bytes, &state.component_tag, offline, http)?;
        if release.target_commit != state.component_target_commit {
            return Err("cached manifest release commit does not match update state".to_string());
        }
    }
    match validate_release_manifest_bytes(&release, compatible) {
        Ok(m) => Ok(Some((m, cached))),
        Err(e) => {
            if tolerate_repair {
                let _ = fs::remove_file(&cached);
                return Ok(None);
            }
            Err(e)
        }
    }
}

fn load_setup_manifest(
    args: &SetupArgs,
    roots: &SetupRoots,
    running_version: &str,
    http: &dyn HttpTransport,
) -> Result<(ComponentManifest, Option<ResolvedRelease>, Option<String>), String> {
    if let Some(ref raw_path) = args.manifest {
        let path = expand_user(raw_path);
        let zero_sha = "0".repeat(64);
        let cache_manifest_dir =
            PathBuf::from(verified_manifest_path(&roots.cache_root, &zero_sha)?)
                .parent()
                .map(Path::to_path_buf);
        let in_cache = cache_manifest_dir.as_ref().is_some_and(|dir| {
            let p_parent = path.parent();
            let direct_eq = p_parent.is_some_and(|p| p == dir.as_path());
            let resolved_eq = p_parent.is_some_and(|p| {
                brigade_memory::fsio::resolve(p) == brigade_memory::fsio::resolve(dir)
            });
            direct_eq || resolved_eq
        });
        if args.allow_compatible_stable_manifest.is_some() || in_cache {
            let ver = args
                .allow_compatible_stable_manifest
                .as_deref()
                .unwrap_or(running_version);
            let bytes = fs::read(&path).map_err(|_| {
                format!("component manifest could not be loaded: {}", path.display())
            })?;
            let release =
                authenticate_release_manifest(&bytes, &format!("v{ver}"), args.offline, http)?;
            if in_cache {
                let expected_name = format!("{}.json", release.manifest_sha256);
                if path.file_name().and_then(|n| n.to_str()) != Some(expected_name.as_str()) {
                    return Err(format!(
                        "release manifest cache path does not match its verified digest: {}",
                        path.display()
                    ));
                }
            }
            let manifest = validate_release_manifest_bytes(
                &release,
                args.allow_compatible_stable_manifest.is_some(),
            )?;
            return Ok((manifest, None, None));
        }
        let manifest = manifest::load(&path, false, false)?;
        return Ok((manifest, None, None));
    }

    if args.manifest_source == ManifestSource::Standalone {
        return Err(
            "standalone compatibility manifest is not bundled in this Rust binary; pass --manifest <path>"
                .to_string(),
        );
    }

    let st_path = PathBuf::from(update_state_path(&roots.data_root));
    let state = load_update_state(&st_path);
    let beta = state.as_ref().is_some_and(|s| s.channel == "beta");

    let cached_manifest = load_verified_exact_release_manifest(
        roots,
        running_version,
        args.offline,
        !args.offline && !args.dry_run,
        beta && !args.offline,
        http,
    )
    .map_err(|e| format!("exact release manifest setup failed: {e}"))?;

    if let Some((m, _path)) = cached_manifest {
        if beta {
            check_saved_beta_pin(roots, &m, running_version)?;
            let ver = m.brigade_version.clone();
            return Ok((m, None, Some(ver)));
        }
        if args.offline {
            let auto_compat = if m.brigade_version != running_version {
                Some(m.brigade_version.clone())
            } else {
                None
            };
            return Ok((m, None, auto_compat));
        }
    }

    if args.offline {
        return Err("offline setup requires a verified exact-release manifest cache".to_string());
    }

    let tag = format!("v{running_version}");
    let release = resolve_release(
        http,
        false,
        Some(&tag),
        Some(Path::new(&roots.cache_root)),
        None,
    )
    .map_err(|e| format!("exact release manifest setup failed: {e}"))?;
    if !args.dry_run {
        cache_manifest(Path::new(&roots.cache_root), &release)
            .map_err(|e| format!("exact release manifest setup failed: {e}"))?;
    }
    let manifest = validate_release_manifest_bytes(&release, false)
        .map_err(|e| format!("exact release manifest setup failed: {e}"))?;
    Ok((manifest, Some(release), None))
}

fn publish_auto_setup_release_state(
    roots: &SetupRoots,
    release: &ResolvedRelease,
) -> Result<(), String> {
    let st_path = PathBuf::from(update_state_path(&roots.data_root));
    let current = load_update_state(&st_path);
    let (channel, owner, cli_coordinate) = match current {
        None => (
            "stable".to_string(),
            "brigade setup".to_string(),
            release.version.clone(),
        ),
        Some(cur) => (cur.channel, cur.owner, cur.cli_coordinate),
    };
    write_update_state(
        &st_path,
        &UpdateState {
            schema_version: STATE_SCHEMA_VERSION,
            channel,
            owner,
            cli_coordinate,
            component_release_id: release.release_id,
            component_tag: release.tag.clone(),
            component_target_commit: release.target_commit.clone(),
            component_manifest_url: release.manifest_url.clone(),
            component_manifest_sha256: release.manifest_sha256.clone(),
            updated_at: brigade_memory::pytime::utc_now_iso_z(),
        },
    )
}

fn acquire_setup_lock(roots: &SetupRoots) -> Result<brigade_memory::fsio::FileLock, String> {
    let lock_path = PathBuf::from(&roots.data_root)
        .join("brigade")
        .join("setup.lock");
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    brigade_memory::fsio::FileLock::acquire(&lock_path, std::time::Duration::from_secs(30)).map_err(
        |e| {
            format!(
                "another brigade setup or rollback owns lock {}: {e}",
                lock_path.display()
            )
        },
    )
}

pub fn run_setup_with(
    args: &SetupArgs,
    env: &BTreeMap<String, String>,
    running_version: &str,
    platform_override: Option<&str>,
    http: &dyn HttpTransport,
    smoke_runner: &dyn SmokeRunner,
) -> CommandOutcome {
    if args.allow_compatible_stable_manifest.is_some() && args.manifest.is_none() {
        return CommandOutcome::err(
            2,
            "error: --allow-compatible-stable-manifest requires --manifest",
        );
    }

    let result: Result<Option<String>, String> = (|| {
        if args.dry_run && args.rollback {
            return Err("--dry-run and --rollback cannot be used together".to_string());
        }
        if args.rollback && !args.components.is_empty() {
            return Err("--component and --rollback cannot be used together".to_string());
        }

        let roots = resolve_roots(env, None)?;
        let platform = match platform_override {
            Some(p) => p.to_string(),
            None => manifest::platform_key(None, None)?,
        };

        if args.rollback {
            let _setup_lock = acquire_setup_lock(&roots)?;
            run_rollback(&roots, &platform, smoke_runner)?;
            return Ok(None);
        }

        let _setup_lock = if !args.dry_run {
            Some(acquire_setup_lock(&roots)?)
        } else {
            None
        };

        let (manifest_obj, auto_release, auto_compatible_ver) =
            load_setup_manifest(args, &roots, running_version, http)?;

        let compatible_ver = auto_compatible_ver
            .as_deref()
            .or(args.allow_compatible_stable_manifest.as_deref());
        let compatible_stable = compatible_ver.is_some_and(|v| v == manifest_obj.brigade_version);

        if manifest_obj.brigade_version != running_version && !compatible_stable {
            return Err(format!(
                "brigade_version mismatch: manifest requires '{}', running Brigade '{}'",
                manifest_obj.brigade_version, running_version
            ));
        }

        let requested: Vec<String> = args
            .components
            .iter()
            .map(|c| c.as_str().to_string())
            .collect();

        let current_state_path = PathBuf::from(installed_state_path(&roots.data_root));
        let previous_state_path = PathBuf::from(installed_previous_state_path(&roots.data_root));

        if args.dry_run {
            let current_state = load_installed_state(&current_state_path);
            let opt_in = setup_opt_in(&requested, current_state.as_ref());
            let plan = build_setup_plan(&manifest_obj, &platform, &roots, &opt_in)?;
            return Ok(Some(render_setup_dry_run(
                running_version,
                &manifest_obj,
                &platform,
                &plan,
            )));
        }

        let current_state = load_installed_state(&current_state_path);

        if current_state_path.exists() && current_state.is_none() {
            return Err(format!(
                "invalid installed state: {}",
                current_state_path.display()
            ));
        }

        let opt_in = setup_opt_in(&requested, current_state.as_ref());
        let plan = build_setup_plan(&manifest_obj, &platform, &roots, &opt_in)?;
        let assets: Vec<&SetupPlanAction> = plan
            .iter()
            .filter(|entry| entry.action == "verify-cache")
            .collect();

        for entry in &assets {
            let asset = resolve_asset(&manifest_obj, &entry.component_id, &platform)?;
            fetch_asset_to_cache(asset, Path::new(&entry.cache_path), args.offline, http)?;
        }

        let managed_paths: BTreeMap<String, PathBuf> = assets
            .iter()
            .map(|e| (e.component_id.clone(), PathBuf::from(&e.managed_path)))
            .collect();
        let expected_ids: Vec<String> = assets.iter().map(|e| e.component_id.clone()).collect();

        let mut to_snapshot: Vec<PathBuf> = managed_paths.values().cloned().collect();
        if let Some(ref cur) = current_state {
            for cid in cur.components.keys() {
                to_snapshot.push(PathBuf::from(managed_executable_path(
                    &roots.data_root,
                    cid,
                )));
            }
        }
        to_snapshot.push(current_state_path.clone());
        to_snapshot.push(previous_state_path.clone());
        if auto_release.is_some() {
            to_snapshot.push(PathBuf::from(update_state_path(&roots.data_root)));
        }
        let snapshots = snapshot_paths(&to_snapshot)?;

        let tx_res: Result<(), String> = (|| {
            for entry in &assets {
                let mp = &managed_paths[&entry.component_id];
                if !managed_executable_is_ready(mp, entry.byte_size, &entry.sha256) {
                    let cp = Path::new(&entry.cache_path);
                    verify_cached_asset(cp, entry.byte_size, &entry.sha256)?;
                    materialize_executable(cp, mp)?;
                }
            }
            for entry in &assets {
                verify_cached_asset(
                    &managed_paths[&entry.component_id],
                    entry.byte_size,
                    &entry.sha256,
                )?;
            }
            run_post_install_smoke(&managed_paths, &expected_ids, smoke_runner)?;

            let mut next_components = BTreeMap::new();
            for entry in &assets {
                next_components.insert(
                    entry.component_id.clone(),
                    InstalledComponentRecord {
                        component_revision: entry.component_revision.clone(),
                        asset_name: entry.asset_name.clone(),
                        byte_size: entry.byte_size,
                        sha256: entry.sha256.clone(),
                        download_url: entry.download_url.clone(),
                        executable: managed_paths[&entry.component_id].display().to_string(),
                    },
                );
            }
            let next_state = InstalledState {
                schema_version: state::SCHEMA_VERSION,
                brigade_version: running_version.to_string(),
                manifest_revision: manifest_obj.manifest_revision.clone(),
                platform: platform.clone(),
                installed_at: brigade_memory::pytime::utc_now_iso_z(),
                components: next_components,
            };

            if let Some(ref cur) = current_state {
                let obsolete: Vec<String> = cur
                    .components
                    .keys()
                    .filter(|cid| !next_state.components.contains_key(*cid))
                    .cloned()
                    .collect();
                remove_transaction_managed_binaries(&roots.data_root, cur, &obsolete)?;
                if should_rotate_previous(Some(cur), &next_state) {
                    write_installed_state(&previous_state_path, cur)?;
                }
            }
            write_installed_state(&current_state_path, &next_state)?;
            if let Some(ref rel) = auto_release {
                publish_auto_setup_release_state(&roots, rel)?;
            }
            Ok(())
        })();

        if let Err(err) = tx_res {
            if let Err(restore_err) = restore_snapshots(&snapshots) {
                return Err(format!(
                    "{err}; failed to restore prior managed files: {restore_err}"
                ));
            }
            return Err(err);
        }

        Ok(None)
    })();

    match result {
        Ok(Some(out)) => CommandOutcome::ok(out),
        Ok(None) => CommandOutcome::ok_empty(),
        Err(err) => CommandOutcome::err(1, format!("component setup: {err}")),
    }
}

pub fn dispatch(args: &SetupArgs) -> CommandOutcome {
    let env = current_env();
    let http = DefaultCurlTransport;
    let runner = SystemSmokeRunner;
    run_setup_with(args, &env, crate::VERSION, None, &http, &runner)
}
