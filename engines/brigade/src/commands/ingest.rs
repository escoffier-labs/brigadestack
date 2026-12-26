//! `brigade ingest` CLI wiring over `brigade-memory::handoff::ingest`.

use std::path::PathBuf;

use brigade_memory::care::tend::tend;
use brigade_memory::handoff::{IngestRequest, run_ingest};
use clap::Args;

use crate::CommandOutcome;
use crate::commands::expand_user;

#[derive(Debug, Args)]
pub struct IngestArgs {
    /// Target workspace or repo to ingest handoffs from.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Preview actions without modifying files.
    #[arg(long)]
    pub dry_run: bool,
    /// Promote validated create-card/update-card handoffs directly into memory/cards/.
    #[arg(long)]
    pub promote_cards: bool,
    /// Route validated no-card handoffs into safe target documents (or overflow cards).
    #[arg(long)]
    pub route_documents: bool,
    /// Skip the post-ingest inbox tend pass.
    #[arg(long)]
    pub no_tend: bool,
}

pub fn dispatch(args: &IngestArgs) -> CommandOutcome {
    let target = expand_user(&args.target);
    let result = run_ingest(&IngestRequest {
        target: &target,
        owner: None,
        dry_run: args.dry_run,
        promote_cards: args.promote_cards,
        route_documents: args.route_documents,
    });
    if result.exit_code == 0 && !args.dry_run && !args.no_tend {
        let _ = tend(&target, &[String::from("inbox")], false, false);
    }
    let stdout = (!result.stdout.is_empty()).then(|| {
        result
            .stdout
            .strip_suffix('\n')
            .unwrap_or(&result.stdout)
            .to_string()
    });
    let stderr = (!result.stderr.is_empty()).then(|| {
        result
            .stderr
            .strip_suffix('\n')
            .unwrap_or(&result.stderr)
            .to_string()
    });
    CommandOutcome {
        exit_code: result.exit_code as u8,
        stdout,
        stderr,
    }
}
