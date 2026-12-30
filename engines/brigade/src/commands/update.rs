//! `brigade update` — update Brigade through an immutable stable or beta channel.
//!
//! Mirrors `src/brigade/cli/update.py`, `src/brigade/update_cmd.py`, and
//! `src/brigade/update_notify.py`.

pub mod notify;
pub mod release;
pub mod state;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, ValueEnum};

use crate::CommandOutcome;
use crate::commands::setup::manifest::{
    ComponentManifest, platform_key, release_version_tuple,
};
use crate::commands::setup::paths::{
    cache_root, current_env, data_root, installed_state_path, managed_executable_path,
    update_lock_path, update_state_path, verified_manifest_path,
};
use crate::commands::setup::pins::MANIFEST_DIGESTS;
use crate::commands::setup::state::{InstalledState, load_installed_state};
use crate::commands::setup::transport::{DefaultCurlTransport, HttpTransport};
use crate::commands::setup::{
    SetupRoots, build_setup_plan, managed_executable_is_ready, setup_opt_in,
};

use self::notify::run_refresh_with;
use self::release::{
    PYPI_PROJECT, ResolvedRelease, cache_manifest, parse_tag, resolve_beta_cli_version,
    resolve_release, validate_release_manifest_bytes,
};
use self::state::{
    STATE_SCHEMA_VERSION, UpdateLock, UpdateState, canonical_release_url, default_pid_alive,
    ensure_channel_ownership, load_update_state, same_coordinates, write_update_state,
};

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Beta,
}

impl UpdateChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Update channel.
    #[arg(long, value_enum, default_value_t = UpdateChannel::Stable)]
    pub channel: UpdateChannel,
    /// Resolve and report the immutable update without writing.
    #[arg(long)]
    pub dry_run: bool,
    /// Explicitly transfer user-global update ownership to the selected channel.
    #[arg(long)]
    pub switch_channel: bool,
    #[arg(long, hide = true)]
    pub notify_refresh: bool,
}

#[derive(Debug, Clone)]
pub struct UpdatePaths {
    pub data_root: PathBuf,
    pub cache_root: PathBuf,
    pub brigade_executable: PathBuf,
    pub pipx_executable: String,
}

pub trait UpdateRunner {
    fn run(&self, argv: &[String]) -> Result<i32, String>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemUpdateRunner;

impl UpdateRunner for SystemUpdateRunner {
    fn run(&self, argv: &[String]) -> Result<i32, String> {
        let Some((prog, args)) = argv.split_first() else {
            return Err("empty update command".to_string());
        };
        let status = Command::new(prog)
            .args(args)
            .status()
            .map_err(|e| format!("failed to execute {prog}: {e}"))?;
        Ok(status.code().unwrap_or(1))
    }
}

pub fn default_update_paths(env: &BTreeMap<String, String>) -> Result<UpdatePaths, String> {
    let dr = data_root(env, None)?;
    let cr = cache_root(env, None)?;
    let bin_dir = if let Some(pipx_bin) = env.get("PIPX_BIN_DIR").filter(|s| !s.is_empty()) {
        PathBuf::from(pipx_bin)
    } else if let Some(home) = env.get("HOME").filter(|s| !s.is_empty()) {
        PathBuf::from(home).join(".local").join("bin")
    } else if let Some(profile) = env.get("USERPROFILE").filter(|s| !s.is_empty()) {
        PathBuf::from(profile).join(".local").join("bin")
    } else {
        PathBuf::from(".local").join("bin")
    };
    let exe_name = if cfg!(windows) {
        "brigade.exe"
    } else {
        "brigade"
    };
    Ok(UpdatePaths {
        data_root: PathBuf::from(dr),
        cache_root: PathBuf::from(cr),
        brigade_executable: bin_dir.join(exe_name),
        pipx_executable: "pipx".to_string(),
    })
}

fn is_npm_managed(env: &BTreeMap<String, String>) -> bool {
    env.get("BRIGADE_DISTRIBUTION")
        .is_some_and(|v| v.eq_ignore_ascii_case("npm"))
        || env
            .get("BRIGADE_NPM_MANAGED")
            .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

pub fn format_command(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if !arg.is_empty()
                && arg.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'=' | b'@')
                })
            {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\"'\"'"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn installed_engines_match(
    roots: &SetupRoots,
    installed: Option<&InstalledState>,
    manifest: &ComponentManifest,
    platform: &str,
) -> bool {
    let Some(inst) = installed else {
        return false;
    };
    if inst.manifest_revision != manifest.manifest_revision || inst.platform != platform {
        return false;
    }
    let opt_in = setup_opt_in(&[], Some(inst));
    let Ok(plan) = build_setup_plan(manifest, platform, roots, &opt_in) else {
        return false;
    };
    let assets: BTreeMap<String, _> = plan
        .into_iter()
        .filter(|e| e.action == "verify-cache")
        .map(|e| (e.component_id.clone(), e))
        .collect();
    if inst.components.len() != assets.len() {
        return false;
    }
    for (cid, entry) in &assets {
        let Some(rec) = inst.components.get(cid) else {
            return false;
        };
        if rec.component_revision != entry.component_revision
            || rec.asset_name != entry.asset_name
            || rec.byte_size != entry.byte_size
            || rec.sha256 != entry.sha256
            || canonical_release_url(&rec.download_url) != canonical_release_url(&entry.download_url)
            || rec.executable != entry.managed_path
            || !managed_executable_is_ready(
                Path::new(&entry.managed_path),
                entry.byte_size,
                &entry.sha256,
            )
        {
            return false;
        }
    }
    true
}

fn cached_pinned_manifest_for_revision(
    cache_root: &str,
    target_revision: &str,
) -> Option<(ComponentManifest, PathBuf)> {
    for &(revision, digest) in MANIFEST_DIGESTS {
        if revision != target_revision {
            continue;
        }
        let Ok(path_str) = verified_manifest_path(cache_root, digest) else {
            continue;
        };
        let path = PathBuf::from(path_str);
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if brigade_verify_engine::sha256_hex(&bytes) != digest {
            continue;
        }
        let Some((tag, commit)) = revision.split_once('+') else {
            continue;
        };
        let Some(version) = parse_tag(tag) else {
            continue;
        };
        let rel = ResolvedRelease {
            release_id: 0,
            tag: tag.to_string(),
            version,
            target_commit: commit.to_string(),
            manifest_url: String::new(),
            manifest_size: bytes.len() as u64,
            manifest_sha256: digest.to_string(),
            manifest_bytes: bytes,
        };
        if let Ok(m) = validate_release_manifest_bytes(&rel, true) {
            return Some((m, path));
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn repair_matching_engines(
    paths: &UpdatePaths,
    release: &ResolvedRelease,
    manifest: ComponentManifest,
    mut setup_command: Vec<String>,
    channel: &str,
    coordinate: &str,
    platform: &str,
    http: &dyn HttpTransport,
    runner: &dyn UpdateRunner,
    dry_run: bool,
) -> Result<String, String> {
    let roots = SetupRoots {
        data_root: paths.data_root.display().to_string(),
        cache_root: paths.cache_root.display().to_string(),
    };
    let installed = load_installed_state(Path::new(&installed_state_path(&roots.data_root)));
    let mut repair_tag = release.tag.clone();
    let mut cache_release: Option<ResolvedRelease> = Some(release.clone());
    let mut active_manifest = manifest;
    let mut preserving: Option<String> = None;

    if let Some(ref inst) = installed {
        if inst.manifest_revision != active_manifest.manifest_revision {
            let tag = inst.manifest_revision.split('+').next().unwrap_or("");
            let inst_ver_str = tag.strip_prefix('v').unwrap_or(inst.brigade_version.as_str());
            let inst_ver = release_version_tuple(inst_ver_str);
            let target_ver = release_version_tuple(&release.version);
            if let (Some(v), Some(t)) = (inst_ver, target_ver) {
                if v > t {
                    repair_tag = format!("v{inst_ver_str}");
                    let pres_msg = format!(
                        "brigade update: preserving newer managed engine release {repair_tag} (selected {})",
                        release.tag
                    );
                    preserving = Some(pres_msg.clone());
                    cache_release = None;

                    if let Some((cand, cand_path)) =
                        cached_pinned_manifest_for_revision(&roots.cache_root, &inst.manifest_revision)
                    {
                        let ver = cand.brigade_version.clone();
                        active_manifest = cand;
                        setup_command = vec![
                            setup_command[0].clone(),
                            "setup".to_string(),
                            "--manifest".to_string(),
                            cand_path.display().to_string(),
                            "--allow-compatible-stable-manifest".to_string(),
                            ver,
                        ];
                    } else {
                        let intact = !inst.components.is_empty()
                            && inst.components.iter().all(|(name, rec)| {
                                managed_executable_is_ready(
                                    Path::new(&managed_executable_path(&roots.data_root, name)),
                                    rec.byte_size,
                                    &rec.sha256,
                                )
                            });
                        if intact {
                            return Ok(format!(
                                "{pres_msg}. No verified manifest for the installed revision is cached."
                            ));
                        }
                        if parse_tag(tag).is_none() {
                            return Err(format!(
                                "cannot repair newer engine release {repair_tag} without its verified manifest. Run setup from the corresponding CLI or pass its verified manifest explicitly."
                            ));
                        }
                        let resolved = resolve_release(
                            http,
                            false,
                            Some(tag),
                            Some(&paths.cache_root),
                            None,
                        )?;
                        let validated = validate_release_manifest_bytes(&resolved, true)?;
                        if validated.manifest_revision != inst.manifest_revision {
                            return Err(format!(
                                "published manifest for {tag} does not match the installed revision"
                            ));
                        }
                        let cached_p = verified_manifest_path(
                            &roots.cache_root,
                            &resolved.manifest_sha256,
                        )?;
                        let ver = validated.brigade_version.clone();
                        active_manifest = validated;
                        cache_release = Some(resolved);
                        setup_command = vec![
                            setup_command[0].clone(),
                            "setup".to_string(),
                            "--manifest".to_string(),
                            cached_p,
                            "--allow-compatible-stable-manifest".to_string(),
                            ver,
                        ];
                    }
                }
            }
        }
    }

    if installed_engines_match(&roots, installed.as_ref(), &active_manifest, platform) {
        return Ok(preserving.unwrap_or_else(|| {
            format!("brigade update: {channel} already owns {coordinate}; no changes")
        }));
    }
    if dry_run {
        return Ok(format!(
            "brigade update: would run setup with the verified manifest for {repair_tag}"
        ));
    }
    if let Some(ref rel) = cache_release {
        cache_manifest(&paths.cache_root, rel)?;
    }
    let code = runner.run(&setup_command)?;
    if code != 0 {
        return Err(format!(
            "engine repair failed: {}",
            format_command(&setup_command)
        ));
    }
    Ok(format!(
        "brigade update: repairing managed engines for {repair_tag}"
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn run_update_with(
    args: &UpdateArgs,
    env: &BTreeMap<String, String>,
    paths_override: Option<UpdatePaths>,
    platform_override: Option<&str>,
    http: &dyn HttpTransport,
    runner: &dyn UpdateRunner,
    now_iso: &dyn Fn() -> String,
    pid_alive: &dyn Fn(u32) -> bool,
) -> CommandOutcome {
    if args.notify_refresh {
        let code = run_refresh_with(env, brigade_memory::pytime::now_seconds(), http);
        return CommandOutcome {
            exit_code: code,
            stdout: None,
            stderr: None,
        };
    }

    if is_npm_managed(env) {
        return CommandOutcome::err(
            1,
            "brigade update: this installation is managed by npm. \
Use the package you installed (`brigadestack` or `@escoffier-labs/brigade`) for <package>. \
For a global install, run `npm install --global <package>@latest` then `brigade setup`. \
For a project install, run `npm install <package>@latest` from that project, then `npm exec -- brigade setup`. \
For npx, run `npx --package <package>@latest brigade setup`. \
These setup commands assume a stable or absent update pin. \
For a stale beta pin, use a compatible manifest as described in docs/update-channels.md#repair-managed-engines.",
        );
    }

    let channel = args.channel.as_str();
    let result: Result<Option<String>, String> = (|| {
        let selected_paths = match paths_override {
            Some(p) => p,
            None => default_update_paths(env)?,
        };
        let platform = match platform_override {
            Some(p) => p.to_string(),
            None => platform_key(None, None)?,
        };
        let data_root_str = selected_paths.data_root.display().to_string();
        let state_path = PathBuf::from(update_state_path(&data_root_str));
        let lock_path = PathBuf::from(update_lock_path(&data_root_str));

        let _lock = if args.dry_run {
            None
        } else {
            Some(UpdateLock::acquire(&lock_path, pid_alive)?)
        };

        let current = load_update_state(&state_path);
        if state_path.exists() && current.is_none() {
            return Err(format!("invalid update state: {}", state_path.display()));
        }
        ensure_channel_ownership(current.as_ref(), channel, args.switch_channel)?;

        let release = resolve_release(
            http,
            true,
            None,
            Some(&selected_paths.cache_root),
            None,
        )?;
        let manifest = validate_release_manifest_bytes(&release, channel == "beta")?;
        let coordinate = if channel == "stable" {
            release.version.clone()
        } else {
            resolve_beta_cli_version(http)?
        };
        let compatible_manifest_ver = if channel == "beta" {
            if manifest.brigade_version != release.version {
                return Err(
                    "beta stable manifest compatibility handoff is internally inconsistent"
                        .to_string(),
                );
            }
            Some(manifest.brigade_version.clone())
        } else {
            None
        };

        let next_state = UpdateState {
            schema_version: STATE_SCHEMA_VERSION,
            channel: channel.to_string(),
            owner: "brigade update".to_string(),
            cli_coordinate: coordinate.clone(),
            component_release_id: release.release_id,
            component_tag: release.tag.clone(),
            component_target_commit: release.target_commit.clone(),
            component_manifest_url: release.manifest_url.clone(),
            component_manifest_sha256: release.manifest_sha256.clone(),
            updated_at: now_iso(),
        };

        let cached_manifest_path = PathBuf::from(verified_manifest_path(
            &selected_paths.cache_root.display().to_string(),
            &release.manifest_sha256,
        )?);
        let mut setup_command = vec![
            selected_paths.brigade_executable.display().to_string(),
            "setup".to_string(),
            "--manifest".to_string(),
            cached_manifest_path.display().to_string(),
        ];
        if let Some(ref compat_ver) = compatible_manifest_ver {
            setup_command.push("--allow-compatible-stable-manifest".to_string());
            setup_command.push(compat_ver.clone());
        }

        if let Some(ref cur) = current {
            if same_coordinates(cur, &next_state) {
                let msg = repair_matching_engines(
                    &selected_paths,
                    &release,
                    manifest,
                    setup_command,
                    channel,
                    &coordinate,
                    &platform,
                    http,
                    runner,
                    args.dry_run,
                )?;
                return Ok(Some(msg));
            }
        }

        let pipx_spec = format!("{PYPI_PROJECT}=={coordinate}");
        let install_command = vec![
            selected_paths.pipx_executable.clone(),
            "install".to_string(),
            "--force".to_string(),
            pipx_spec,
        ];

        if args.dry_run {
            let lines = vec![
                format_command(&install_command),
                format!(
                    "brigade update: would run setup with the verified manifest for {} using {}",
                    release.tag,
                    selected_paths.brigade_executable.display()
                ),
            ];
            return Ok(Some(lines.join("\n")));
        }

        let written_manifest = cache_manifest(&selected_paths.cache_root, &release)?;
        if written_manifest != cached_manifest_path {
            return Err("verified manifest cache path changed unexpectedly".to_string());
        }

        for cmd in [&install_command, &setup_command] {
            let code = runner.run(cmd)?;
            if code != 0 {
                return Err(format!("update command failed: {}", format_command(cmd)));
            }
        }

        write_update_state(&state_path, &next_state)?;
        Ok(None)
    })();

    match result {
        Ok(Some(out)) => CommandOutcome::ok(out),
        Ok(None) => CommandOutcome::ok_empty(),
        Err(err) => CommandOutcome::err(1, format!("brigade update: {err}")),
    }
}

pub fn dispatch(args: &UpdateArgs) -> CommandOutcome {
    let env = current_env();
    let http = DefaultCurlTransport;
    let runner = SystemUpdateRunner;
    run_update_with(
        args,
        &env,
        None,
        None,
        &http,
        &runner,
        &brigade_memory::pytime::utc_now_iso_z,
        &default_pid_alive,
    )
}
