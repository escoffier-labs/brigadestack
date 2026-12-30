//! The version compiled into `brigade` follows `BRIGADE_RELEASE_TAG` at build time.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use brigade_cli::commands::setup::manifest::{
    KNOWN_COMPONENT_IDS, OPT_IN_COMPONENT_IDS, SUPPORTED_PLATFORMS,
};
use brigade_cli::commands::update::release::REPOSITORY;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

const TAG_ENV: &str = "BRIGADE_RELEASE_TAG";
const COMMIT: &str = "1111111111111111111111111111111111111111";

fn cargo_build(tag: Option<&str>) -> (Output, PathBuf) {
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("stamped-version");
    let mut command = Command::new(env!("CARGO"));
    command
        .args(["build", "--locked", "--offline", "-p", "brigade-cli"])
        .args(["--bin", "brigade", "--target-dir"])
        .arg(&target)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove(TAG_ENV);
    if let Some(tag) = tag {
        command.env(TAG_ENV, tag);
    }
    let output = command.output().expect("run cargo build");
    let bin = target
        .join("debug")
        .join(format!("brigade{}", std::env::consts::EXE_SUFFIX));
    (output, bin)
}

fn brigade(bin: &Path, home: &Path) -> Command {
    let mut command = Command::new(bin);
    command
        .env("HOME", home)
        .env("XDG_DATA_HOME", home.join("data"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("LOCALAPPDATA", home.join("localappdata"))
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove(TAG_ENV);
    command
}

fn release_manifest(dir: &Path, version: &str) -> PathBuf {
    let tag = format!("v{version}");
    let mut components = Map::new();
    for &id in KNOWN_COMPONENT_IDS {
        if OPT_IN_COMPONENT_IDS.contains(&id) {
            continue;
        }
        let assets: Map<String, Value> = SUPPORTED_PLATFORMS
            .iter()
            .map(|&platform| {
                let suffix = if platform.starts_with("windows-") {
                    ".exe"
                } else {
                    ""
                };
                let name = format!("{id}-{platform}{suffix}");
                let asset = json!({
                    "asset_name": name,
                    "byte_size": 1,
                    "sha256": "a".repeat(64),
                    "download_url":
                        format!("https://github.com/{REPOSITORY}/releases/download/{tag}/{name}"),
                });
                (platform.to_string(), asset)
            })
            .collect();
        components.insert(
            id.to_string(),
            json!({
                "component_revision": COMMIT,
                "executable": id,
                "source": {"repository": REPOSITORY, "release_tag": tag},
                "assets": assets,
            }),
        );
    }
    let manifest = json!({
        "schema_version": 1,
        "brigade_version": version,
        "manifest_revision": format!("{tag}+{COMMIT}"),
        "supported_platforms": SUPPORTED_PLATFORMS,
        "components": components,
    });
    let path = dir.join(format!("manifest-{version}.json"));
    fs::write(&path, manifest.to_string()).unwrap();
    path
}

fn assert_reports_version(bin: &Path, version: &str) {
    let tmp = TempDir::new().unwrap();
    for arg in ["--version", "-V", "version"] {
        let output = brigade(bin, tmp.path()).arg(arg).output().unwrap();
        assert!(output.status.success(), "{arg}: {output:?}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim_end(),
            format!("brigade {version}"),
            "{arg}"
        );
    }
}

fn assert_setup_matches_release_manifest(bin: &Path, version: &str) {
    let tmp = TempDir::new().unwrap();
    let setup = |manifest: &Path| {
        brigade(bin, tmp.path())
            .args(["setup", "--dry-run", "--manifest"])
            .arg(manifest)
            .output()
            .unwrap()
    };

    let accepted = setup(&release_manifest(tmp.path(), version));
    assert!(accepted.status.success(), "{accepted:?}");
    let stdout = String::from_utf8_lossy(&accepted.stdout);
    assert!(
        stdout.contains(&format!("brigade_version: {version}\n")),
        "{stdout}"
    );

    let other = "123.0.0";
    let refused = setup(&release_manifest(tmp.path(), other));
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!(
            "manifest requires '{other}', running Brigade '{version}'"
        )),
        "{stderr}"
    );
}

/// `setup` without a manifest asks GitHub for the tag of the running version.
/// A stub `curl` records the request and fails, so nothing leaves the machine.
#[cfg(unix)]
fn assert_setup_requests_release_tag(bin: &Path, version: &str) {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let stub_dir = tmp.path().join("bin");
    fs::create_dir(&stub_dir).unwrap();
    let stub = stub_dir.join("curl");
    fs::write(&stub, "#!/bin/sh\n/bin/cat >>\"$CURL_LOG\"\nexit 7\n").unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
    let log = tmp.path().join("curl.log");

    let output = brigade(bin, tmp.path())
        .args(["setup", "--dry-run"])
        .env("PATH", &stub_dir)
        .env("CURL_LOG", &log)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let requests = fs::read_to_string(&log).unwrap();
    assert!(
        requests.contains(&format!("/releases/tags/v{version}\"")),
        "{requests}"
    );
}

fn assert_uses_version(bin: &Path, version: &str) {
    assert_reports_version(bin, version);
    assert_setup_matches_release_manifest(bin, version);
    #[cfg(unix)]
    assert_setup_requests_release_tag(bin, version);
}

#[test]
fn this_build_uses_the_release_tag_or_the_package_version() {
    let expected = match option_env!("BRIGADE_RELEASE_TAG") {
        Some(tag) => tag.strip_prefix('v').expect("validated by build.rs"),
        None => env!("CARGO_PKG_VERSION"),
    };
    assert_eq!(brigade_cli::VERSION, expected);
    assert_uses_version(Path::new(env!("CARGO_BIN_EXE_brigade")), expected);
}

/// One test, because the builds share a target directory: each new tag must
/// invalidate the version compiled by the previous build.
#[test]
fn release_builds_follow_the_tag() {
    for tag in ["v0.38.2", "v987.65.43"] {
        let (build, bin) = cargo_build(Some(tag));
        assert!(
            build.status.success(),
            "{tag}: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        assert_uses_version(&bin, &tag[1..]);
    }

    for tag in ["", "0.38.2", "v0.38", "v0.38.2-rc.1", "v0.38.2.1", "v0..2"] {
        let (build, _) = cargo_build(Some(tag));
        assert!(!build.status.success(), "{tag:?} must fail the build");
        let stderr = String::from_utf8_lossy(&build.stderr);
        assert!(stderr.contains("must be an exact vX.Y.Z tag"), "{stderr}");
    }

    let (build, bin) = cargo_build(None);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert_reports_version(&bin, env!("CARGO_PKG_VERSION"));
}
