//! Resolves the version compiled into the `brigade` binaries.
//!
//! The release workflow sets `BRIGADE_RELEASE_TAG` to the pushed tag (`vX.Y.Z`).
//! Builds without it fall back to the Cargo package version.

const TAG_ENV: &str = "BRIGADE_RELEASE_TAG";

fn release_version(tag: &str) -> Result<&str, String> {
    tag.strip_prefix('v')
        .filter(|version| {
            let parts: Vec<&str> = version.split('.').collect();
            parts.len() == 3
                && parts
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
        .ok_or_else(|| format!("{TAG_ENV} must be an exact vX.Y.Z tag, got {tag:?}"))
}

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={TAG_ENV}");
    let version = match std::env::var(TAG_ENV) {
        Ok(tag) => release_version(&tag)?.to_string(),
        Err(std::env::VarError::NotPresent) => {
            std::env::var("CARGO_PKG_VERSION").map_err(|e| e.to_string())?
        }
        Err(e) => return Err(format!("{TAG_ENV}: {e}")),
    };
    println!("cargo:rustc-env=BRIGADE_CLI_VERSION={version}");
    Ok(())
}
