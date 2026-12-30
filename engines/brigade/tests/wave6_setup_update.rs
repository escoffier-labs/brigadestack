use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use brigade_cli::commands::setup::manifest::{
    self, DEFAULT_COMPONENT_IDS, KNOWN_COMPONENT_IDS, SUPPORTED_PLATFORMS,
};
use brigade_cli::commands::setup::paths::{
    cache_root, cached_asset_path, data_root, installed_previous_state_path, installed_state_path,
    managed_executable_path, update_lock_path, update_notify_cache_path, update_state_path,
    verified_manifest_path,
};
use brigade_cli::commands::setup::smoke::{SmokeOutput, SmokeRunner, SystemSmokeRunner};
use brigade_cli::commands::setup::state::{is_valid_iso_datetime, load_installed_state};
use brigade_cli::commands::setup::transport::{
    HttpTransport, RedirectPolicy, TransportError, is_release_asset_redirect,
    is_release_asset_redirect_with, is_verified_rename_redirect,
};
use brigade_cli::commands::setup::{ManifestSource, OptInComponent, SetupArgs, run_setup_with};
use brigade_cli::commands::update::notify::{CHECK_URL, run_refresh_with};
use brigade_cli::commands::update::release::{
    MANIFEST_ASSET, PYPI_PROJECT_JSON_URL, RENAMED_REPOSITORY, REPOSITORY, REPOSITORY_ID,
};
use brigade_cli::commands::update::state::load_update_state;
use brigade_cli::commands::update::{
    UpdateArgs, UpdateChannel, UpdatePaths, UpdateRunner, run_update_with,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const TEST_COMMIT: &str = "1111111111111111111111111111111111111111";
const TEST_COMMIT_V2: &str = "2222222222222222222222222222222222222222";

fn brigade_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    brigade_verify_engine::sha256_hex(bytes)
}

fn temp_env(tmp: &TempDir) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let root = tmp.path();
    env.insert("HOME".to_string(), root.display().to_string());
    env.insert(
        "XDG_DATA_HOME".to_string(),
        root.join("xdg-data").display().to_string(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        root.join("xdg-cache").display().to_string(),
    );
    env.insert(
        "LOCALAPPDATA".to_string(),
        root.join("localappdata").display().to_string(),
    );
    env
}

fn build_fixture_manifest(
    version: &str,
    commit: &str,
    include_hub: bool,
    payload_seed: &str,
) -> (Vec<u8>, BTreeMap<String, Vec<u8>>) {
    let tag = format!("v{version}");
    let mut components = Map::new();
    let mut url_payloads = BTreeMap::new();

    for &cid in KNOWN_COMPONENT_IDS {
        if cid == "brigade-hub" && !include_hub {
            continue;
        }
        let mut assets = Map::new();
        let plats: &[&str] = if cid == "brigade-hub" {
            &["linux-amd64", "linux-arm64"]
        } else {
            SUPPORTED_PLATFORMS
        };
        for &plat in plats {
            let ext = if plat.starts_with("windows-") {
                ".exe"
            } else {
                ""
            };
            let asset_name = format!("{cid}-{plat}{ext}");
            let payload =
                format!("#!/bin/sh\n# {cid} {plat} {payload_seed}\necho ok\n").into_bytes();
            let digest = sha256_hex(&payload);
            let url =
                format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{asset_name}");
            url_payloads.insert(url.clone(), payload.clone());
            assets.insert(
                plat.to_string(),
                json!({
                    "asset_name": asset_name,
                    "byte_size": payload.len() as u64,
                    "sha256": digest,
                    "download_url": url,
                }),
            );
        }
        components.insert(
            cid.to_string(),
            json!({
                "component_revision": commit,
                "executable": cid,
                "source": {
                    "repository": REPOSITORY,
                    "release_tag": tag,
                },
                "assets": Value::Object(assets),
            }),
        );
    }

    let manifest = json!({
        "schema_version": 1,
        "brigade_version": version,
        "manifest_revision": format!("v{version}+{commit}"),
        "supported_platforms": SUPPORTED_PLATFORMS,
        "components": Value::Object(components),
    });
    let bytes = serde_json::to_vec_pretty(&manifest).expect("serialize manifest");
    (bytes, url_payloads)
}

#[derive(Default)]
struct MockHttp {
    responses: Mutex<BTreeMap<String, Result<Vec<u8>, TransportError>>>,
    calls: Mutex<Vec<String>>,
}

impl MockHttp {
    fn insert_bytes(&self, url: impl Into<String>, bytes: Vec<u8>) {
        self.responses.lock().unwrap().insert(url.into(), Ok(bytes));
    }

    fn insert_json(&self, url: impl Into<String>, value: &Value) {
        let bytes = serde_json::to_vec(value).unwrap();
        self.insert_bytes(url, bytes);
    }

    fn insert_err(&self, url: impl Into<String>, err: TransportError) {
        self.responses.lock().unwrap().insert(url.into(), Err(err));
    }

    fn recorded_calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl HttpTransport for MockHttp {
    fn get_bytes(
        &self,
        url: &str,
        _headers: &[(&str, &str)],
        _bearer_token: Option<&str>,
        max_bytes: Option<u64>,
        _timeout_secs: u64,
        _policy: &RedirectPolicy,
    ) -> Result<Vec<u8>, TransportError> {
        self.calls.lock().unwrap().push(url.to_string());
        let map = self.responses.lock().unwrap();
        let entry = map
            .get(url)
            .cloned()
            .unwrap_or_else(|| Err(TransportError::Io(format!("unexpected mock URL: {url}"))))?;
        if let Some(limit) = max_bytes {
            if entry.len() as u64 > limit {
                return Err(TransportError::SizeExceeded { limit });
            }
        }
        Ok(entry)
    }
}

struct MockSmoke {
    fail_component: Option<String>,
    invocations: Mutex<Vec<Vec<String>>>,
}

impl MockSmoke {
    fn ok() -> Self {
        Self {
            fail_component: None,
            invocations: Mutex::new(Vec::new()),
        }
    }

    fn failing(component: &str) -> Self {
        Self {
            fail_component: Some(component.to_string()),
            invocations: Mutex::new(Vec::new()),
        }
    }
}

impl SmokeRunner for MockSmoke {
    fn run(
        &self,
        argv: &[String],
        _stdin_data: Option<&str>,
        _timeout: Duration,
    ) -> Result<SmokeOutput, String> {
        self.invocations.lock().unwrap().push(argv.to_vec());
        let bin = Path::new(&argv[0])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if self.fail_component.as_deref() == Some(bin) {
            return Ok(SmokeOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: "simulated smoke failure".to_string(),
            });
        }
        let stdout = match bin {
            "brigade-code-graph-mcp" => json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "serverInfo": {"name": "brigade-code-graph"}
                }
            })
            .to_string(),
            "agent-notify" => json!({"version": "0.38.2"}).to_string(),
            "brigade-hub" => "brigade-hub 0.38.2\n".to_string(),
            _ => format!("Usage: {bin} [OPTIONS]\n"),
        };
        Ok(SmokeOutput {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        })
    }
}

struct MockRunner {
    fail_on_index: Option<usize>,
    commands: Arc<Mutex<Vec<Vec<String>>>>,
}

impl MockRunner {
    fn ok() -> (Self, Arc<Mutex<Vec<Vec<String>>>>) {
        let cmds = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                fail_on_index: None,
                commands: cmds.clone(),
            },
            cmds,
        )
    }

    fn failing_at(index: usize) -> (Self, Arc<Mutex<Vec<Vec<String>>>>) {
        let cmds = Arc::new(Mutex::new(Vec::new()));
        (
            Self {
                fail_on_index: Some(index),
                commands: cmds.clone(),
            },
            cmds,
        )
    }
}

impl UpdateRunner for MockRunner {
    fn run(&self, argv: &[String]) -> Result<i32, String> {
        let mut guard = self.commands.lock().unwrap();
        let idx = guard.len();
        guard.push(argv.to_vec());
        if self.fail_on_index == Some(idx) {
            Ok(1)
        } else {
            Ok(0)
        }
    }
}

fn wire_github_release(
    http: &MockHttp,
    repo: &str,
    version: &str,
    commit: &str,
    manifest_bytes: &[u8],
    annotated_tag: bool,
) {
    let tag = format!("v{version}");
    let manifest_sha = sha256_hex(manifest_bytes);
    let manifest_url =
        format!("https://github.com/{repo}/releases/download/{tag}/{MANIFEST_ASSET}");

    let release_json = json!({
        "id": 987654321u64,
        "tag_name": tag,
        "draft": false,
        "prerelease": false,
        "assets": [
            {
                "name": MANIFEST_ASSET,
                "browser_download_url": manifest_url,
                "size": manifest_bytes.len() as u64,
                "digest": format!("sha256:{manifest_sha}"),
            }
        ]
    });

    http.insert_json(
        format!("https://api.github.com/repos/{repo}/releases/latest"),
        &release_json,
    );
    http.insert_json(
        format!("https://api.github.com/repos/{repo}/releases/tags/{tag}"),
        &release_json,
    );
    http.insert_json(
        format!("https://api.github.com/repos/{repo}"),
        &json!({"id": REPOSITORY_ID, "full_name": repo}),
    );

    if annotated_tag {
        let tag_obj_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        http.insert_json(
            format!("https://api.github.com/repos/{repo}/git/ref/tags/{tag}"),
            &json!({
                "ref": format!("refs/tags/{tag}"),
                "object": {"type": "tag", "sha": tag_obj_sha},
            }),
        );
        http.insert_json(
            format!("https://api.github.com/repos/{repo}/git/tags/{tag_obj_sha}"),
            &json!({
                "tag": tag,
                "object": {"type": "commit", "sha": commit},
            }),
        );
    } else {
        http.insert_json(
            format!("https://api.github.com/repos/{repo}/git/ref/tags/{tag}"),
            &json!({
                "ref": format!("refs/tags/{tag}"),
                "object": {"type": "commit", "sha": commit},
            }),
        );
    }
    http.insert_bytes(manifest_url, manifest_bytes.to_vec());
}

#[test]
fn cli_flag_validation_dry_run_offline_and_npm_refusal() {
    let tmp = TempDir::new().unwrap();
    let xdg_data = tmp.path().join("data");
    let xdg_cache = tmp.path().join("cache");

    // --allow-compatible-stable-manifest without --manifest => exit 2
    let bad = brigade_bin()
        .args(["setup", "--allow-compatible-stable-manifest", "0.38.2"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));

    // --dry-run --rollback => exit 1
    let combo1 = brigade_bin()
        .args(["setup", "--dry-run", "--rollback"])
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(combo1.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&combo1.stderr)
            .contains("--dry-run and --rollback cannot be used together")
    );

    // --component --rollback => exit 1
    let combo2 = brigade_bin()
        .args(["setup", "--component", "brigade-hub", "--rollback"])
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(combo2.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&combo2.stderr)
            .contains("--component and --rollback cannot be used together")
    );

    // --offline with empty cache => exit 1 fail-closed
    let offline = brigade_bin()
        .args(["setup", "--offline"])
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(offline.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&offline.stderr)
            .contains("offline setup requires a verified exact-release manifest cache")
    );

    // Valid schema v1 manifest with --dry-run => exit 0 and zero writes
    let dry_data = tmp.path().join("dry-data");
    let dry_cache = tmp.path().join("dry-cache");
    let (manifest_bytes, _) = build_fixture_manifest(brigade_cli::VERSION, TEST_COMMIT, true, "v1");
    let manifest_path = tmp.path().join("manifest-v1.json");
    fs::write(&manifest_path, &manifest_bytes).unwrap();

    let dry = brigade_bin()
        .args(["setup", "--dry-run", "--manifest"])
        .arg(&manifest_path)
        .env("XDG_DATA_HOME", &dry_data)
        .env("XDG_CACHE_HOME", &dry_cache)
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(stdout.contains("component setup dry-run"));
    for &cid in DEFAULT_COMPONENT_IDS {
        assert!(stdout.contains(&format!("component: {cid}")));
    }
    assert!(!stdout.contains("component: brigade-hub"));
    assert!(!dry_data.exists());
    assert!(!dry_cache.exists());

    // With --component brigade-hub => includes brigade-hub
    let dry_hub = brigade_bin()
        .args([
            "setup",
            "--dry-run",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--component",
            "brigade-hub",
        ])
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert!(dry_hub.status.success());
    assert!(String::from_utf8_lossy(&dry_hub.stdout).contains("component: brigade-hub"));

    // update --notify-refresh with BRIGADE_NO_UPDATE_CHECK=1 => exit 0
    let notify = brigade_bin()
        .args(["update", "--notify-refresh"])
        .env("BRIGADE_NO_UPDATE_CHECK", "1")
        .env("XDG_CACHE_HOME", &xdg_cache)
        .output()
        .unwrap();
    assert_eq!(notify.status.code(), Some(0));

    // update under npm distribution => exit 1 with npm guidance
    let npm = brigade_bin()
        .args(["update", "--dry-run"])
        .env("BRIGADE_DISTRIBUTION", "npm")
        .output()
        .unwrap();
    assert_eq!(npm.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&npm.stderr).contains("managed by npm"));
}

#[test]
fn private_paths_and_traversal_safety() {
    let mut env = BTreeMap::new();
    let base = PathBuf::from("/tmp/brigade-user");
    env.insert("HOME".to_string(), base.display().to_string());
    env.insert(
        "XDG_DATA_HOME".to_string(),
        base.join("custom-data").display().to_string(),
    );
    env.insert(
        "XDG_CACHE_HOME".to_string(),
        base.join("custom-cache").display().to_string(),
    );
    let win_local = ["C:", "Users", "tester", "AppData", "Local"].join("\\");
    env.insert("LOCALAPPDATA".to_string(), win_local.clone());

    assert_eq!(
        data_root(&env, Some("linux")).unwrap(),
        base.join("custom-data").display().to_string()
    );
    assert_eq!(
        cache_root(&env, Some("darwin")).unwrap(),
        base.join("Library/Caches").display().to_string()
    );
    assert_eq!(data_root(&env, Some("windows")).unwrap(), win_local);

    let valid_sha = "a".repeat(64);
    assert!(cached_asset_path("/tmp/cache", &valid_sha, "brigade-verify-linux-amd64").is_ok());
    assert!(cached_asset_path("/tmp/cache", &valid_sha, "../escape").is_err());
    assert!(cached_asset_path("/tmp/cache", &valid_sha, "a/b").is_err());
    assert!(cached_asset_path("/tmp/cache", &valid_sha, r"a\b").is_err());
    assert!(cached_asset_path("/tmp/cache", "not-a-sha", "ok").is_err());
    assert!(verified_manifest_path("/tmp/cache", "not-a-sha").is_err());

    // Redirect policy helpers
    assert!(is_release_asset_redirect(
        "https://objects.githubusercontent.com/bucket/asset",
        "https://github.com/escoffier-labs/brigade/releases/download/v0.38.2/a"
    ));
    assert!(!is_release_asset_redirect(
        "https://evil.example.com/asset",
        "https://github.com/escoffier-labs/brigade/releases/download/v0.38.2/a"
    ));
    let userinfo_url = format!("https://{}@objects.githubusercontent.com/asset", "u");
    assert!(!is_release_asset_redirect(
        &userinfo_url,
        "https://github.com/escoffier-labs/brigade/releases/download/v0.38.2/a"
    ));
    assert!(is_verified_rename_redirect(
        "https://api.github.com/repos/escoffier-labs/brigade/releases/latest",
        "https://api.github.com/repositories/1238165856/releases/latest"
    ));
    assert!(!is_verified_rename_redirect(
        "https://api.github.com/repos/escoffier-labs/brigade/releases/latest",
        "https://api.github.com/repositories/999999999/releases/latest"
    ));
}

#[test]
fn manifest_validation_rejects_untrusted_urls_and_bad_schemas() {
    let tmp = TempDir::new().unwrap();
    let (bytes, _) = build_fixture_manifest("0.38.2", TEST_COMMIT, false, "seed");
    let mut val: Value = serde_json::from_slice(&bytes).unwrap();

    // Non-HTTPS URL rejected
    val["components"]["brigade-verify"]["assets"]["linux-amd64"]["download_url"] = json!(
        "http://github.com/escoffier-labs/brigade/releases/download/v0.38.2/brigade-verify-linux-amd64"
    );
    let bad_path = tmp.path().join("bad-url.json");
    fs::write(&bad_path, serde_json::to_vec(&val).unwrap()).unwrap();
    assert!(manifest::load(&bad_path, false, false).is_err());

    // Query string rejected
    val["components"]["brigade-verify"]["assets"]["linux-amd64"]["download_url"] = json!(
        "https://github.com/escoffier-labs/brigade/releases/download/v0.38.2/brigade-verify-linux-amd64?token=leak"
    );
    fs::write(&bad_path, serde_json::to_vec(&val).unwrap()).unwrap();
    assert!(manifest::load(&bad_path, false, false).is_err());

    // Unsupported schema_version rejected
    val["schema_version"] = json!(2);
    fs::write(&bad_path, serde_json::to_vec(&val).unwrap()).unwrap();
    assert!(manifest::load(&bad_path, false, false).is_err());
}

#[test]
fn setup_install_repair_opt_in_smoke_rollback_and_explicit_rollback() {
    let tmp = TempDir::new().unwrap();
    let env = temp_env(&tmp);
    let http = MockHttp::default();
    let smoke_ok = MockSmoke::ok();

    let (m1_bytes, m1_assets) = build_fixture_manifest("0.38.2", TEST_COMMIT, true, "v1");
    let m1_path = tmp.path().join("manifest-v1.json");
    fs::write(&m1_path, &m1_bytes).unwrap();
    for (url, payload) in &m1_assets {
        http.insert_bytes(url, payload.clone());
    }

    // 1. Fresh install of default components
    let args = SetupArgs {
        dry_run: false,
        offline: false,
        rollback: false,
        manifest: Some(m1_path.clone()),
        allow_compatible_stable_manifest: None,
        manifest_source: ManifestSource::Auto,
        components: vec![],
    };
    let out = run_setup_with(&args, &env, "0.38.2", Some("linux-amd64"), &http, &smoke_ok);
    assert_eq!(out.exit_code, 0, "stderr={:?}", out.stderr);

    let dr = data_root(&env, None).unwrap();
    let state1 = load_installed_state(Path::new(&installed_state_path(&dr))).expect("state1");
    assert_eq!(state1.components.len(), DEFAULT_COMPONENT_IDS.len());
    assert!(!state1.components.contains_key("brigade-hub"));
    assert!(!Path::new(&installed_previous_state_path(&dr)).exists());

    // 2. Corrupt one managed binary and repair offline from verified cache
    let verify_bin = PathBuf::from(managed_executable_path(&dr, "brigade-verify"));
    fs::write(&verify_bin, b"corrupted").unwrap();
    let offline_args = SetupArgs {
        offline: true,
        ..args
    };
    let repair_out = run_setup_with(
        &offline_args,
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &MockHttp::default(), // zero network allowed!
        &smoke_ok,
    );
    assert_eq!(repair_out.exit_code, 0, "stderr={:?}", repair_out.stderr);
    assert_ne!(fs::read(&verify_bin).unwrap(), b"corrupted");

    // 3. Add opt-in brigade-hub -> rotates installed.json to installed.previous.json
    let hub_args = SetupArgs {
        dry_run: false,
        offline: false,
        rollback: false,
        manifest: Some(m1_path.clone()),
        allow_compatible_stable_manifest: None,
        manifest_source: ManifestSource::Auto,
        components: vec![OptInComponent::BrigadeHub],
    };
    let hub_out = run_setup_with(
        &hub_args,
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http,
        &smoke_ok,
    );
    assert_eq!(hub_out.exit_code, 0, "stderr={:?}", hub_out.stderr);
    let state2 = load_installed_state(Path::new(&installed_state_path(&dr))).expect("state2");
    assert!(state2.components.contains_key("brigade-hub"));
    let prev = load_installed_state(Path::new(&installed_previous_state_path(&dr))).expect("prev");
    assert!(!prev.components.contains_key("brigade-hub"));

    // 4. Smoke failure during v2 upgrade restores v1 binaries & state transactionally
    let (m2_bytes, m2_assets) = build_fixture_manifest("0.38.2", TEST_COMMIT_V2, true, "v2");
    let m2_path = tmp.path().join("manifest-v2.json");
    fs::write(&m2_path, &m2_bytes).unwrap();
    for (url, payload) in &m2_assets {
        http.insert_bytes(url, payload.clone());
    }
    let before_verify_bytes = fs::read(&verify_bin).unwrap();
    let smoke_fail = MockSmoke::failing("brigade-verify");
    let upgrade_args = SetupArgs {
        dry_run: false,
        offline: false,
        rollback: false,
        manifest: Some(m2_path),
        allow_compatible_stable_manifest: None,
        manifest_source: ManifestSource::Auto,
        components: vec![],
    };
    let fail_out = run_setup_with(
        &upgrade_args,
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http,
        &smoke_fail,
    );
    assert_eq!(fail_out.exit_code, 1);
    assert_eq!(fs::read(&verify_bin).unwrap(), before_verify_bytes);
    let state_after_fail =
        load_installed_state(Path::new(&installed_state_path(&dr))).expect("restored");
    assert_eq!(state_after_fail.manifest_revision, state2.manifest_revision);

    // 5. Explicit --rollback restores previous state (removes brigade-hub)
    let rb_args = SetupArgs {
        dry_run: false,
        offline: false,
        rollback: true,
        manifest: None,
        allow_compatible_stable_manifest: None,
        manifest_source: ManifestSource::Auto,
        components: vec![],
    };
    let rb_out = run_setup_with(
        &rb_args,
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &MockHttp::default(),
        &smoke_ok,
    );
    assert_eq!(rb_out.exit_code, 0, "stderr={:?}", rb_out.stderr);
    let state_rb = load_installed_state(Path::new(&installed_state_path(&dr))).expect("rb");
    assert!(!state_rb.components.contains_key("brigade-hub"));
    assert!(!Path::new(&managed_executable_path(&dr, "brigade-hub")).exists());
}

#[test]
fn update_stable_beta_channel_ownership_rename_lock_and_notify() {
    let tmp = TempDir::new().unwrap();
    let env = temp_env(&tmp);
    let dr = PathBuf::from(data_root(&env, None).unwrap());
    let cr = PathBuf::from(cache_root(&env, None).unwrap());
    let paths = UpdatePaths {
        data_root: dr.clone(),
        cache_root: cr.clone(),
        brigade_executable: tmp.path().join("bin").join("brigade"),
        pipx_executable: "pipx".to_string(),
    };

    let (manifest_bytes, _) = build_fixture_manifest("0.38.2", TEST_COMMIT, true, "v1");
    let http = MockHttp::default();
    wire_github_release(
        &http,
        REPOSITORY,
        "0.38.2",
        TEST_COMMIT,
        &manifest_bytes,
        true,
    );

    let now = || "2026-12-29T20:00:00Z".to_string();
    let alive = |_: u32| true;

    // 1. Stable --dry-run writes nothing
    let (runner_dry, cmds_dry) = MockRunner::ok();
    let dry_args = UpdateArgs {
        channel: UpdateChannel::Stable,
        dry_run: true,
        switch_channel: false,
        notify_refresh: false,
    };
    let dry_out = run_update_with(
        &dry_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_dry,
        &now,
        &alive,
    );
    assert_eq!(dry_out.exit_code, 0, "stderr={:?}", dry_out.stderr);
    assert!(
        dry_out
            .stdout
            .as_deref()
            .unwrap()
            .contains("brigadestack==0.38.2")
    );
    assert!(cmds_dry.lock().unwrap().is_empty());
    assert!(!Path::new(&update_state_path(&dr.display().to_string())).exists());

    // 2. Failing setup command does NOT publish update-state.json (no fake success)
    let (runner_fail, _) = MockRunner::failing_at(1);
    let live_args = UpdateArgs {
        dry_run: false,
        ..dry_args
    };
    let fail_out = run_update_with(
        &live_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_fail,
        &now,
        &alive,
    );
    assert_eq!(fail_out.exit_code, 1);
    assert!(!Path::new(&update_state_path(&dr.display().to_string())).exists());

    // 3. Live stable update succeeds, caches manifest, runs pipx + setup, writes update-state.json
    let (runner_ok, cmds_ok) = MockRunner::ok();
    let ok_out = run_update_with(
        &live_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_ok,
        &now,
        &alive,
    );
    assert_eq!(ok_out.exit_code, 0, "stderr={:?}", ok_out.stderr);
    let ran = cmds_ok.lock().unwrap().clone();
    assert_eq!(ran.len(), 2);
    assert_eq!(
        ran[0],
        vec!["pipx", "install", "--force", "brigadestack==0.38.2"]
    );
    assert_eq!(ran[1][1], "setup");
    assert_eq!(ran[1][2], "--manifest");

    let st = load_update_state(Path::new(&update_state_path(&dr.display().to_string())))
        .expect("update state written");
    assert_eq!(st.channel, "stable");
    assert_eq!(st.cli_coordinate, "0.38.2");
    assert_eq!(st.component_target_commit, TEST_COMMIT);

    // 4. Cross-channel update to beta without --switch-channel is refused
    let beta_no_switch = UpdateArgs {
        channel: UpdateChannel::Beta,
        dry_run: false,
        switch_channel: false,
        notify_refresh: false,
    };
    let (runner_beta, _) = MockRunner::ok();
    let refused = run_update_with(
        &beta_no_switch,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_beta,
        &now,
        &alive,
    );
    assert_eq!(refused.exit_code, 1);
    assert!(
        refused
            .stderr
            .as_deref()
            .unwrap()
            .contains("--switch-channel")
    );

    // 5. Beta with --switch-channel selects newest non-yanked 0.33.0.devYYYYMMDD wheel
    http.insert_json(
        PYPI_PROJECT_JSON_URL,
        &json!({
            "releases": {
                "0.33.0.dev20260401": [
                    {"filename": "brigadestack-0.33.0.dev20260401-py3-none-any.whl", "yanked": false}
                ],
                "0.33.0.dev20260405": [
                    {"filename": "brigadestack-0.33.0.dev20260405-py3-none-any.whl", "yanked": true}
                ],
                "0.33.0.dev20260403": [
                    {"filename": "brigadestack-0.33.0.dev20260403-py3-none-any.whl", "yanked": false}
                ]
            }
        }),
    );
    let beta_switch = UpdateArgs {
        channel: UpdateChannel::Beta,
        dry_run: false,
        switch_channel: true,
        notify_refresh: false,
    };
    let (runner_beta2, cmds_beta2) = MockRunner::ok();
    let beta_out = run_update_with(
        &beta_switch,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_beta2,
        &now,
        &alive,
    );
    assert_eq!(beta_out.exit_code, 0, "stderr={:?}", beta_out.stderr);
    let beta_cmds = cmds_beta2.lock().unwrap().clone();
    assert_eq!(
        beta_cmds[0],
        vec![
            "pipx",
            "install",
            "--force",
            "brigadestack==0.33.0.dev20260403"
        ]
    );
    assert!(beta_cmds[1].contains(&"--allow-compatible-stable-manifest".to_string()));
    assert!(beta_cmds[1].contains(&"0.38.2".to_string()));

    // 6. Live update.lock refuses concurrent update; stale lock is reclaimed
    let lock_file = PathBuf::from(update_lock_path(&dr.display().to_string()));
    fs::write(&lock_file, r#"{"pid": 424242}"#).unwrap();
    let (runner_locked, _) = MockRunner::ok();
    let locked_out = run_update_with(
        &beta_switch,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_locked,
        &now,
        &|pid| pid == 424242,
    );
    assert_eq!(locked_out.exit_code, 1);
    assert!(locked_out.stderr.as_deref().unwrap().contains("owns lock"));

    // Dead PID lock is reclaimed
    let (runner_reclaim, _) = MockRunner::ok();
    let reclaimed_out = run_update_with(
        &beta_switch,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_reclaim,
        &now,
        &|_| false,
    );
    assert_eq!(
        reclaimed_out.exit_code, 0,
        "stderr={:?}",
        reclaimed_out.stderr
    );

    // 7. Repository rename redirect (brigade -> brigadestack) verified by immutable repo ID
    let tmp_rename = TempDir::new().unwrap();
    let env_rename = temp_env(&tmp_rename);
    let paths_rename = UpdatePaths {
        data_root: PathBuf::from(data_root(&env_rename, None).unwrap()),
        cache_root: PathBuf::from(cache_root(&env_rename, None).unwrap()),
        brigade_executable: tmp_rename.path().join("bin").join("brigade"),
        pipx_executable: "pipx".to_string(),
    };
    let http_rename = MockHttp::default();
    http_rename.insert_err(
        format!("https://api.github.com/repos/{REPOSITORY}/releases/latest"),
        TransportError::RepositoryRenamed {
            original: format!("https://api.github.com/repos/{REPOSITORY}/releases/latest"),
            target: format!("https://api.github.com/repositories/{REPOSITORY_ID}/releases/latest"),
        },
    );
    wire_github_release(
        &http_rename,
        RENAMED_REPOSITORY,
        "0.38.2",
        TEST_COMMIT,
        &manifest_bytes,
        false,
    );
    let (runner_ren, _) = MockRunner::ok();
    let ren_out = run_update_with(
        &dry_args,
        &env_rename,
        Some(paths_rename),
        Some("linux-amd64"),
        &http_rename,
        &runner_ren,
        &now,
        &alive,
    );
    assert_eq!(ren_out.exit_code, 0, "stderr={:?}", ren_out.stderr);
    assert!(
        http_rename
            .recorded_calls()
            .iter()
            .any(|u| u.contains(RENAMED_REPOSITORY))
    );

    // 8. --notify-refresh writes update-notify.json and exits 0 even on network errors
    let http_notify = MockHttp::default();
    http_notify.insert_json(CHECK_URL, &json!({"latest": "0.39.0"}));
    let mut notify_env = env.clone();
    notify_env.remove("CI");
    notify_env.remove("BRIGADE_NO_UPDATE_CHECK");
    assert_eq!(run_refresh_with(&notify_env, 1700000000.0, &http_notify), 0);
    let notify_path = update_notify_cache_path(&cr.display().to_string());
    let notify_json: Value =
        serde_json::from_str(&fs::read_to_string(&notify_path).unwrap()).unwrap();
    assert_eq!(notify_json["latest"], "0.39.0");
    assert_eq!(notify_json["checked_at"], 1700000000.0);

    // Network failure still exits 0
    assert_eq!(
        run_refresh_with(&notify_env, 1700000001.0, &MockHttp::default()),
        0
    );
}

#[test]
fn redirect_allowlist_blocks_host_confusion_ports_and_manifest_github_web() {
    let orig = "https://github.com/escoffier-labs/brigade/releases/download/v0.38.2/component-manifest-v1.json";

    // Host confusion via ?, #, and backslash must be rejected
    assert!(!is_release_asset_redirect(
        "https://attacker.example?.githubusercontent.com/asset",
        orig
    ));
    assert!(!is_release_asset_redirect(
        "https://attacker.example#.githubusercontent.com/asset",
        orig
    ));
    assert!(!is_release_asset_redirect(
        "https://attacker.example\\.githubusercontent.com/asset",
        orig
    ));
    assert!(!is_release_asset_redirect(
        "https://.githubusercontent.com/asset",
        orig
    ));

    // Non-443 ports and malformed ports must be rejected; explicit :443 allowed
    assert!(!is_release_asset_redirect(
        "https://objects.githubusercontent.com:8443/asset",
        orig
    ));
    assert!(!is_release_asset_redirect(
        "https://objects.githubusercontent.com:/asset",
        orig
    ));
    assert!(is_release_asset_redirect(
        "https://objects.githubusercontent.com:443/asset",
        orig
    ));
    assert!(is_release_asset_redirect(
        "https://OBJECTS.GITHUBUSERCONTENT.COM/asset",
        orig
    ));

    // Control/whitespace chars rejected
    assert!(!is_release_asset_redirect(
        "https://objects.githubusercontent.com/asset\nX-Injected: 1",
        orig
    ));

    // Manifest redirects reject arbitrary github.com paths, allow exact
    // repository rename redirects, and release assets allow github.com.
    let other_gh = "https://github.com/attacker/repo/releases/download/v1/x";
    let renamed_manifest = "https://github.com/escoffier-labs/brigadestack/releases/download/v0.38.2/component-manifest-v1.json";
    assert!(!is_release_asset_redirect_with(other_gh, orig, false));
    assert!(is_release_asset_redirect_with(
        renamed_manifest,
        orig,
        false
    ));
    assert!(is_release_asset_redirect_with(other_gh, orig, true));
    assert!(is_release_asset_redirect_with(orig, orig, false));
}

#[cfg(unix)]
#[test]
fn system_smoke_runner_drains_large_output_without_deadlocking() {
    let runner = SystemSmokeRunner;
    // Emit > 128 KiB to stdout and > 64 KiB to stderr (exceeds Linux 64 KiB pipe buffer).
    let argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        "head -c 140000 /dev/zero | tr '\\0' 'a'; head -c 70000 /dev/zero | tr '\\0' 'b' >&2"
            .to_string(),
    ];
    let out = runner
        .run(&argv, None, Duration::from_secs(10))
        .expect("large output should not deadlock");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout.len(), 140_000);
    assert_eq!(out.stderr.len(), 70_000);
}

#[test]
fn notify_respects_brigade_telemetry_opt_out_and_channel_allowlist() {
    struct HeaderRecordingHttp {
        last_headers: Arc<Mutex<Vec<(String, String)>>>,
    }
    impl HttpTransport for HeaderRecordingHttp {
        fn get_bytes(
            &self,
            _url: &str,
            headers: &[(&str, &str)],
            _bearer_token: Option<&str>,
            _max_bytes: Option<u64>,
            _timeout_secs: u64,
            _policy: &RedirectPolicy,
        ) -> Result<Vec<u8>, TransportError> {
            *self.last_headers.lock().unwrap() = headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            Ok(br#"{"latest":"0.39.0"}"#.to_vec())
        }
    }

    let tmp = TempDir::new().unwrap();
    let base_env = temp_env(&tmp);
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let http = HeaderRecordingHttp {
        last_headers: Arc::clone(&recorded),
    };

    // BRIGADE_TELEMETRY=0 / false / off / no all disable version/OS/channel headers
    for val in ["0", "false", "OFF", " no "] {
        let mut env = base_env.clone();
        env.insert("BRIGADE_TELEMETRY".to_string(), val.to_string());
        env.insert("BRIGADE_INSTALL_CHANNEL".to_string(), "pipx".to_string());
        assert_eq!(run_refresh_with(&env, 1700000000.0, &http), 0);
        let hdrs = recorded.lock().unwrap().clone();
        assert_eq!(
            hdrs,
            vec![(
                "User-Agent".to_string(),
                "brigadestack-update-check".to_string()
            )]
        );
    }

    // Unrecognized BRIGADE_INSTALL_CHANNEL is never forwarded; falls back to "source"
    let mut env_bad_ch = base_env.clone();
    env_bad_ch.insert(
        "BRIGADE_INSTALL_CHANNEL".to_string(),
        "attacker-custom-value".to_string(),
    );
    assert_eq!(run_refresh_with(&env_bad_ch, 1700000001.0, &http), 0);
    let hdrs = recorded.lock().unwrap().clone();
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "X-Brigade-Channel" && v == "source"),
        "expected fallback channel 'source', got {hdrs:?}"
    );

    // Allowlisted channel is forwarded verbatim
    let mut env_pipx = base_env.clone();
    env_pipx.insert("BRIGADE_INSTALL_CHANNEL".to_string(), "pipx".to_string());
    assert_eq!(run_refresh_with(&env_pipx, 1700000002.0, &http), 0);
    let hdrs = recorded.lock().unwrap().clone();
    assert!(
        hdrs.iter()
            .any(|(k, v)| k == "X-Brigade-Channel" && v == "pipx"),
        "expected allowlisted channel 'pipx', got {hdrs:?}"
    );
}

#[test]
fn iso_datetime_validation_and_rollback_unknown_current_component() {
    // Strict ISO-8601 datetime checks
    assert!(is_valid_iso_datetime("2026-07-19T12:00:00Z"));
    assert!(is_valid_iso_datetime("2026-07-19T12:00:00.123456+00:00"));
    assert!(is_valid_iso_datetime("2026-07-19 12:00:00+02:00"));
    assert!(!is_valid_iso_datetime("2026-07-19"));
    assert!(!is_valid_iso_datetime("2026-07-19T99:99:99Z"));
    assert!(!is_valid_iso_datetime("2026-07-19T12:00:00garbage"));
    assert!(!is_valid_iso_datetime("2026-07-19T12:00:00+00:00garbage"));

    // run_rollback must reject an unknown component ID in current installed.json
    let tmp = TempDir::new().unwrap();
    let env = temp_env(&tmp);
    let dr = data_root(&env, None).unwrap();

    let (m1_bytes, p1) = build_fixture_manifest("0.38.2", TEST_COMMIT, false, "v1");
    let (m2_bytes, p2) = build_fixture_manifest("0.38.2", TEST_COMMIT_V2, false, "v2");
    let m1_path = tmp.path().join("m1.json");
    let m2_path = tmp.path().join("m2.json");
    fs::write(&m1_path, &m1_bytes).unwrap();
    fs::write(&m2_path, &m2_bytes).unwrap();

    let http1 = MockHttp::default();
    for (u, b) in p1 {
        http1.insert_bytes(u, b);
    }
    let http2 = MockHttp::default();
    for (u, b) in p2 {
        http2.insert_bytes(u, b);
    }
    let smoke = MockSmoke::ok();

    let run1 = run_setup_with(
        &SetupArgs {
            manifest: Some(m1_path.clone()),
            manifest_source: ManifestSource::Auto,
            allow_compatible_stable_manifest: None,
            components: vec![],
            dry_run: false,
            offline: false,
            rollback: false,
        },
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http1,
        &smoke,
    );
    assert_eq!(run1.exit_code, 0, "stderr={:?}", run1.stderr);
    let run2 = run_setup_with(
        &SetupArgs {
            manifest: Some(m2_path.clone()),
            manifest_source: ManifestSource::Auto,
            allow_compatible_stable_manifest: None,
            components: vec![],
            dry_run: false,
            offline: false,
            rollback: false,
        },
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http2,
        &smoke,
    );
    assert_eq!(run2.exit_code, 0, "stderr={:?}", run2.stderr);

    // Inject an unknown component ID into current installed.json
    let cur_path = PathBuf::from(installed_state_path(&dr));
    let mut cur_json: Value =
        serde_json::from_str(&fs::read_to_string(&cur_path).unwrap()).unwrap();
    let sample_rec = cur_json["components"]["sessionfind"].clone();
    cur_json["components"]
        .as_object_mut()
        .unwrap()
        .insert("unknown-rogue-bin".to_string(), sample_rec);
    fs::write(&cur_path, serde_json::to_string_pretty(&cur_json).unwrap()).unwrap();

    let rb = run_setup_with(
        &SetupArgs {
            manifest: None,
            manifest_source: ManifestSource::Auto,
            allow_compatible_stable_manifest: None,
            components: vec![],
            dry_run: false,
            offline: false,
            rollback: true,
        },
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http2,
        &smoke,
    );
    assert_eq!(rb.exit_code, 1);
    assert!(
        rb.stderr
            .as_deref()
            .unwrap()
            .contains("current installed state lists unknown or no components")
    );
}

#[test]
fn update_repair_matching_engines_noop_missing_binary_and_preserve_newer() {
    let tmp = TempDir::new().unwrap();
    let env = temp_env(&tmp);
    let dr = PathBuf::from(data_root(&env, None).unwrap());
    let cr = PathBuf::from(cache_root(&env, None).unwrap());
    let paths = UpdatePaths {
        data_root: dr.clone(),
        cache_root: cr.clone(),
        brigade_executable: tmp.path().join("bin").join("brigade"),
        pipx_executable: "pipx".to_string(),
    };

    let (m_bytes, payloads) = build_fixture_manifest("0.38.2", TEST_COMMIT, false, "v1");
    let http = MockHttp::default();
    wire_github_release(&http, REPOSITORY, "0.38.2", TEST_COMMIT, &m_bytes, false);
    for (u, b) in payloads {
        http.insert_bytes(u, b);
    }

    // First install managed components via setup so installed.json + binaries exist
    let m_path = tmp.path().join("manifest.json");
    fs::write(&m_path, &m_bytes).unwrap();
    let setup_out = run_setup_with(
        &SetupArgs {
            manifest: Some(m_path.clone()),
            manifest_source: ManifestSource::Auto,
            allow_compatible_stable_manifest: None,
            components: vec![],
            dry_run: false,
            offline: false,
            rollback: false,
        },
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http,
        &MockSmoke::ok(),
    );
    assert_eq!(setup_out.exit_code, 0, "stderr={:?}", setup_out.stderr);

    let now = || "2026-07-19T12:00:00Z".to_string();
    let alive = |_: u32| false;
    let live_args = UpdateArgs {
        channel: UpdateChannel::Stable,
        dry_run: false,
        switch_channel: false,
        notify_refresh: false,
    };

    // Initial update writes update-state.json for 0.38.2
    let (runner1, _) = MockRunner::ok();
    let out1 = run_update_with(
        &live_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner1,
        &now,
        &alive,
    );
    assert_eq!(out1.exit_code, 0, "stderr={:?}", out1.stderr);

    // 1. Same-coordinate no-op: all managed binaries intact -> 0 subprocesses run
    let (runner_noop, cmds_noop) = MockRunner::ok();
    let noop_out = run_update_with(
        &live_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_noop,
        &now,
        &alive,
    );
    assert_eq!(noop_out.exit_code, 0, "stderr={:?}", noop_out.stderr);
    assert!(cmds_noop.lock().unwrap().is_empty());
    assert!(
        noop_out
            .stdout
            .as_deref()
            .unwrap()
            .contains("already owns 0.38.2; no changes")
    );

    // 2. Same-coordinate missing-binary repair: delete one managed binary -> runs setup (not pipx)
    let sessionfind_bin = PathBuf::from(managed_executable_path(
        &dr.display().to_string(),
        "sessionfind",
    ));
    fs::remove_file(&sessionfind_bin).unwrap();
    let (runner_repair, cmds_repair) = MockRunner::ok();
    let repair_out = run_update_with(
        &live_args,
        &env,
        Some(paths.clone()),
        Some("linux-amd64"),
        &http,
        &runner_repair,
        &now,
        &alive,
    );
    assert_eq!(repair_out.exit_code, 0, "stderr={:?}", repair_out.stderr);
    let repair_cmds = cmds_repair.lock().unwrap().clone();
    assert_eq!(repair_cmds.len(), 1);
    assert_eq!(repair_cmds[0][1], "setup");

    // 3. Preserve newer managed engine release when installed manifest_revision > target release
    // Restore sessionfind binary and bump installed.json to a newer intact release (0.39.0)
    let setup_restore = run_setup_with(
        &SetupArgs {
            manifest: Some(m_path.clone()),
            manifest_source: ManifestSource::Auto,
            allow_compatible_stable_manifest: None,
            components: vec![],
            dry_run: false,
            offline: false,
            rollback: false,
        },
        &env,
        "0.38.2",
        Some("linux-amd64"),
        &http,
        &MockSmoke::ok(),
    );
    assert_eq!(setup_restore.exit_code, 0);
    let inst_path = PathBuf::from(installed_state_path(&dr.display().to_string()));
    let mut inst_json: Value =
        serde_json::from_str(&fs::read_to_string(&inst_path).unwrap()).unwrap();
    inst_json["brigade_version"] = json!("0.39.0");
    inst_json["manifest_revision"] = json!(format!("v0.39.0+{TEST_COMMIT_V2}"));
    fs::write(
        &inst_path,
        serde_json::to_string_pretty(&inst_json).unwrap(),
    )
    .unwrap();

    let (runner_preserve, cmds_preserve) = MockRunner::ok();
    let preserve_out = run_update_with(
        &live_args,
        &env,
        Some(paths),
        Some("linux-amd64"),
        &http,
        &runner_preserve,
        &now,
        &alive,
    );
    assert_eq!(
        preserve_out.exit_code, 0,
        "stderr={:?}",
        preserve_out.stderr
    );
    assert!(cmds_preserve.lock().unwrap().is_empty());
    assert!(
        preserve_out
            .stdout
            .as_deref()
            .unwrap()
            .contains("preserving newer managed engine release v0.39.0")
    );
}
