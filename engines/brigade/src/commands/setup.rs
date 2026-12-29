//! `brigade setup` — install pinned native Brigade components.

use std::path::PathBuf;

use clap::{Args, ValueEnum};
use serde_json::Value as JsonValue;

use crate::CommandOutcome;
use crate::commands::expand_user;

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

pub fn dispatch(args: &SetupArgs) -> CommandOutcome {
    if args.allow_compatible_stable_manifest.is_some() && args.manifest.is_none() {
        return CommandOutcome::err(
            2,
            "error: --allow-compatible-stable-manifest requires --manifest",
        );
    }

    if args.rollback {
        return CommandOutcome::not_ported("setup --rollback");
    }

    if args.dry_run {
        if let Some(ref manifest_raw) = args.manifest {
            let path = expand_user(manifest_raw);
            let raw = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(err) => {
                    return CommandOutcome::err(
                        1,
                        format!("error: failed to read manifest {}: {err}", path.display()),
                    );
                }
            };
            let val: JsonValue = match serde_json::from_str(&raw) {
                Ok(v) => v,
                Err(err) => {
                    return CommandOutcome::err(
                        1,
                        format!("error: invalid manifest JSON {}: {err}", path.display()),
                    );
                }
            };
            for field in ["brigade_version", "manifest_revision"] {
                let ok = val
                    .get(field)
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !ok {
                    return CommandOutcome::err(
                        1,
                        format!("error: manifest missing required non-empty string '{field}'"),
                    );
                }
            }
            let platforms_ok = val
                .get("supported_platforms")
                .and_then(JsonValue::as_array)
                .is_some_and(|arr| !arr.is_empty());
            if !platforms_ok {
                return CommandOutcome::err(
                    1,
                    "error: manifest missing non-empty 'supported_platforms' list",
                );
            }
            let Some(components) = val.get("components").and_then(JsonValue::as_object) else {
                return CommandOutcome::err(1, "error: manifest missing 'components' object");
            };
            if components.is_empty() {
                return CommandOutcome::err(
                    1,
                    "error: manifest 'components' object must not be empty",
                );
            }
            for (name, spec) in components {
                let Some(sobj) = spec.as_object() else {
                    return CommandOutcome::err(
                        1,
                        format!("error: manifest component '{name}' must be a JSON object"),
                    );
                };
                let has_version = sobj
                    .get("component_revision")
                    .or_else(|| sobj.get("version"))
                    .or_else(|| sobj.get("revision"))
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let has_digest = sobj
                    .get("sha256")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                    || sobj.get("assets").is_some_and(JsonValue::is_object)
                    || sobj
                        .get("artifacts")
                        .and_then(JsonValue::as_object)
                        .is_some_and(|a| !a.is_empty());
                if !has_version || !has_digest {
                    return CommandOutcome::err(
                        1,
                        format!(
                            "error: manifest component '{name}' must specify component_revision/version and assets/sha256"
                        ),
                    );
                }
            }
            let mut lines = vec![format!(
                "setup dry-run: manifest={} ({} component(s))",
                path.display(),
                components.len()
            )];
            for (name, _) in components {
                lines.push(format!("- {name}: planned"));
            }
            return CommandOutcome::ok(lines.join("\n"));
        }
    }

    CommandOutcome::not_ported("setup")
}
