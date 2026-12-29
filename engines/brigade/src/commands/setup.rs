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
            let Some(components) = val.get("components").and_then(JsonValue::as_object) else {
                return CommandOutcome::err(
                    1,
                    "error: manifest missing 'components' object",
                );
            };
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
