//! `brigade update` — update Brigade through an immutable stable or beta channel.

use clap::{Args, ValueEnum};

use crate::CommandOutcome;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Beta,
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

pub fn dispatch(args: &UpdateArgs) -> CommandOutcome {
    if args.notify_refresh {
        return CommandOutcome::not_ported("update --notify-refresh");
    }
    CommandOutcome::not_ported("update")
}
