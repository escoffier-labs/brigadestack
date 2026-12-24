//! `brigade evidence ...` — thin passthrough facade for `brigade-evidence`
//! and `brigade-evidence-gitlog`.

use std::ffi::OsString;

use clap::{Args, Subcommand};

use crate::CommandOutcome;
use crate::commands::engine_bin::{
    EXIT_MISSING_BINARY, resolve_engine_bin, run_passthrough_inherited,
};
use crate::commands::not_ported_subcommand;

pub const EVIDENCE_BIN_NAME: &str = "brigade-evidence";
pub const EVIDENCE_BIN_ENV: &str = "BRIGADE_EVIDENCE_BIN";
pub const EVIDENCE_GITLOG_BIN_NAME: &str = "brigade-evidence-gitlog";
pub const EVIDENCE_GITLOG_BIN_ENV: &str = "BRIGADE_EVIDENCE_GITLOG_BIN";

#[derive(Debug, Args)]
pub struct EvidenceArgs {
    #[command(subcommand)]
    pub command: EvidenceCommand,
}

#[derive(Debug, Args)]
pub struct EvidencePassthroughArgs {
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        hide = true
    )]
    pub args: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
pub enum EvidenceCommand {
    /// Initialize the evidence archive database and directories.
    #[command(disable_help_flag = true)]
    Init(EvidencePassthroughArgs),
    /// Import adapter.v1 JSONL records into the evidence archive.
    #[command(disable_help_flag = true)]
    Import(EvidencePassthroughArgs),
    /// Show evidence archive status.
    #[command(disable_help_flag = true)]
    Status(EvidencePassthroughArgs),
    /// Search the evidence ledger.
    #[command(disable_help_flag = true)]
    Search(EvidencePassthroughArgs),
    /// Show one evidence item by id.
    #[command(disable_help_flag = true)]
    Show(EvidencePassthroughArgs),
    /// Explain how an evidence item was ingested and linked.
    #[command(disable_help_flag = true)]
    Explain(EvidencePassthroughArgs),
    /// Show evidence ledger statistics.
    #[command(disable_help_flag = true)]
    Stats(EvidencePassthroughArgs),
    /// Execute a read-only SQL query against the evidence archive.
    #[command(disable_help_flag = true)]
    Sql(EvidencePassthroughArgs),
    /// Serve the evidence MCP server over stdio.
    #[command(disable_help_flag = true)]
    Mcp(EvidencePassthroughArgs),
    /// Check evidence archive health.
    #[command(disable_help_flag = true)]
    Doctor(EvidencePassthroughArgs),
    /// Inspect or review evidence trust labels.
    #[command(disable_help_flag = true)]
    Trust(EvidencePassthroughArgs),
    /// Print the Brigade Evidence engine version.
    #[command(disable_help_flag = true)]
    Version(EvidencePassthroughArgs),
    /// Crawl sources into the evidence ledger (engine passthrough; `crawl plan` is not ported).
    #[command(disable_help_flag = true)]
    Crawl(EvidencePassthroughArgs),
    /// Run the standalone `brigade-evidence-gitlog` emitter.
    #[command(disable_help_flag = true)]
    Gitlog(EvidencePassthroughArgs),
    /// Unported Python-only `brigade evidence` subcommands (controls, export, memory, ...).
    #[command(external_subcommand)]
    Unported(Vec<OsString>),
}

pub fn dispatch(args: &EvidenceArgs) -> CommandOutcome {
    match &args.command {
        EvidenceCommand::Unported(rest) => not_ported_subcommand("evidence", rest),
        EvidenceCommand::Gitlog(pass) => dispatch_gitlog(&pass.args),
        EvidenceCommand::Crawl(pass) => {
            if pass.args.first().is_some_and(|arg| arg == "plan") {
                return CommandOutcome::not_ported("evidence crawl plan");
            }
            dispatch_evidence("crawl", &pass.args)
        }
        other => {
            let (verb, raw_args) = match other {
                EvidenceCommand::Init(a) => ("init", &a.args),
                EvidenceCommand::Import(a) => ("import", &a.args),
                EvidenceCommand::Status(a) => ("status", &a.args),
                EvidenceCommand::Search(a) => ("search", &a.args),
                EvidenceCommand::Show(a) => ("show", &a.args),
                EvidenceCommand::Explain(a) => ("explain", &a.args),
                EvidenceCommand::Stats(a) => ("stats", &a.args),
                EvidenceCommand::Sql(a) => ("sql", &a.args),
                EvidenceCommand::Mcp(a) => ("mcp", &a.args),
                EvidenceCommand::Doctor(a) => ("doctor", &a.args),
                EvidenceCommand::Trust(a) => ("trust", &a.args),
                EvidenceCommand::Version(a) => ("version", &a.args),
                EvidenceCommand::Crawl(_)
                | EvidenceCommand::Gitlog(_)
                | EvidenceCommand::Unported(_) => unreachable!(),
            };
            dispatch_evidence(verb, raw_args)
        }
    }
}

fn dispatch_evidence(verb: &str, args: &[OsString]) -> CommandOutcome {
    let binary = match resolve_engine_bin(EVIDENCE_BIN_NAME, EVIDENCE_BIN_ENV, &[]) {
        Ok(bin) => bin,
        Err(msg) => return CommandOutcome::err(EXIT_MISSING_BINARY, msg),
    };
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(OsString::from(verb));
    argv.extend(args.iter().cloned());
    run_passthrough_inherited(&binary, &argv, None)
}

fn dispatch_gitlog(args: &[OsString]) -> CommandOutcome {
    let evidence_bin = resolve_engine_bin(EVIDENCE_BIN_NAME, EVIDENCE_BIN_ENV, &[]).ok();
    let extra_bases: Vec<&std::path::Path> = evidence_bin.iter().map(|p| p.as_path()).collect();
    let binary = match resolve_engine_bin(
        EVIDENCE_GITLOG_BIN_NAME,
        EVIDENCE_GITLOG_BIN_ENV,
        &extra_bases,
    ) {
        Ok(bin) => bin,
        Err(msg) => return CommandOutcome::err(EXIT_MISSING_BINARY, msg),
    };
    run_passthrough_inherited(&binary, args, None)
}
