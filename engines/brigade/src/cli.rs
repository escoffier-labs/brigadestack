//! Command tree for the `brigade` binary.
//!
//! One variant per kept verb. A verb that is not ported takes its remaining
//! arguments verbatim, so `brigade <verb> ...` always reaches the "not ported
//! yet" error instead of a parse error about a subcommand tree that does not
//! exist. Partially ported verbs (`work`, `outcome`, `receipts`, `memory`,
//! `handoff`, `fleet`) expose their ported subcommands and route unknown
//! subcommands to the same `NotPorted` error via
//! `#[command(external_subcommand)]`.

use std::ffi::OsString;

use clap::{Args, Parser, Subcommand};

use crate::commands::{
    care::CareArgs, code::CodeArgs, completions::CompletionsArgs, doctor::DoctorArgs,
    evidence::EvidenceArgs, fleet::FleetArgs, guard::GuardArgs, handoff::HandoffArgs,
    handoff_template::HandoffTemplateArgs, hub::HubArgs, ingest::IngestArgs, init::InitArgs,
    memory::MemoryArgs, node::NodeArgs, operator::OperatorArgs, outcome::OutcomeArgs,
    proof::ProofArgs, receipts::ReceiptsArgs, run::RunArgs, runbook::RunbookArgs,
    search::SearchArgs, security::SecurityArgs, setup::SetupArgs, status::StatusArgs,
    tokens::TokensArgs, update::UpdateArgs, work::WorkArgs,
};

#[derive(Debug, Parser)]
#[command(
    name = "brigade",
    version = crate::VERSION,
    about = "BrigadeStack control plane (Rust CLI; all 28 kept verbs wired)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Arguments of a verb with no Rust implementation yet. Accepted and ignored.
#[derive(Debug, Args)]
pub struct Unported {
    #[arg(
        value_name = "ARGS",
        trailing_var_arg = true,
        allow_hyphen_values = true,
        hide = true
    )]
    pub args: Vec<OsString>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Materialize a selection into a target directory.
    Init(InitArgs),
    /// Check workspace health, read-only (target workspace, harness, operator, and agent checks).
    Doctor(DoctorArgs),
    /// Show read-only workspace and station health status.
    Status(StatusArgs),
    /// Print the version.
    Version,
    /// Read-only operator guides, adoption/migration checks, and explicit sync/quickstart commands.
    Operator(OperatorArgs),
    /// Verify receipt digest chains and export receipts for evidence ingest.
    Receipts(ReceiptsArgs),
    /// Draft, lint and inspect memory handoffs.
    Handoff(HandoffArgs),
    /// Search and recall local memory cards.
    Memory(MemoryArgs),
    /// Process writer memory-handoff inboxes into canonical memory.
    Ingest(IngestArgs),
    /// Inspect and manage daily Brigade work tasks, claims and briefs.
    Work(WorkArgs),
    /// Inspect, score, capture, and diagnose the verified outcome ledger.
    Outcome(OutcomeArgs),
    /// Run code graph commands through `brigade-code-graph`.
    Code(CodeArgs),
    /// Inspect and query the evidence ledger via `brigade-evidence` / `brigade-evidence-gitlog`.
    Evidence(EvidenceArgs),
    /// Inspect Fleet Hub runs, claims, sessions and enrolled nodes.
    Fleet(FleetArgs),
    /// Manage hub connectors.
    Hub(HubArgs),
    /// Show or initialize this machine's Brigade node identity.
    Node(NodeArgs),
    /// Run embedded content-guard scanning (`brigade-guard`).
    Guard(GuardArgs),
    /// Security scanning, evidence bundles, suppressions, and closeout commands.
    Security(SecurityArgs),
    /// Print a static shell completion script (bash, zsh, or fish).
    Completions(CompletionsArgs),
    /// Install, audit, and remove operator-owned scheduled care entries.
    Care(CareArgs),
    /// Plan, run, resume, and close out explicit local runbooks.
    Runbook(RunbookArgs),
    /// Inspect and plan code graph + code-search station health.
    Search(SearchArgs),
    /// Inspect and plan Token Glace + usage-tracker station health.
    Tokens(TokensArgs),
    /// Cloud dispatch registry and signed run approvals.
    Run(RunArgs),
    /// Run and gate proof-engineering checks (Kani and Lean 4).
    Proof(ProofArgs),
    /// Print the handoff TEMPLATE.md.
    #[command(name = "handoff-template")]
    HandoffTemplate(HandoffTemplateArgs),
    /// Install pinned native Brigade components.
    Setup(SetupArgs),
    /// Update Brigade through an immutable stable or beta channel.
    Update(UpdateArgs),
}

impl Command {
    /// Every verb, in help order.
    pub const NAMES: [&'static str; 28] = [
        "init",
        "doctor",
        "status",
        "version",
        "operator",
        "receipts",
        "handoff",
        "memory",
        "ingest",
        "work",
        "outcome",
        "code",
        "evidence",
        "fleet",
        "hub",
        "node",
        "guard",
        "security",
        "completions",
        "care",
        "runbook",
        "search",
        "tokens",
        "run",
        "proof",
        "handoff-template",
        "setup",
        "update",
    ];

    /// Verbs that remain completely unported (every invocation exits with `EXIT_NOT_PORTED`).
    pub const UNPORTED_NAMES: [&'static str; 0] = [];

    /// The verb as typed on the command line.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Init(_) => "init",
            Self::Doctor(_) => "doctor",
            Self::Status(_) => "status",
            Self::Version => "version",
            Self::Operator(_) => "operator",
            Self::Receipts(_) => "receipts",
            Self::Handoff(_) => "handoff",
            Self::Memory(_) => "memory",
            Self::Ingest(_) => "ingest",
            Self::Work(_) => "work",
            Self::Outcome(_) => "outcome",
            Self::Code(_) => "code",
            Self::Evidence(_) => "evidence",
            Self::Fleet(_) => "fleet",
            Self::Hub(_) => "hub",
            Self::Node(_) => "node",
            Self::Guard(_) => "guard",
            Self::Security(_) => "security",
            Self::Completions(_) => "completions",
            Self::Care(_) => "care",
            Self::Runbook(_) => "runbook",
            Self::Search(_) => "search",
            Self::Tokens(_) => "tokens",
            Self::Run(_) => "run",
            Self::Proof(_) => "proof",
            Self::HandoffTemplate(_) => "handoff-template",
            Self::Setup(_) => "setup",
            Self::Update(_) => "update",
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;
    use crate::commands::work::WorkCommand;

    #[test]
    fn command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn command_tree_is_exactly_the_kept_verb_set() {
        let command = Cli::command();
        let verbs: Vec<&str> = command
            .get_subcommands()
            .map(|sub| sub.get_name())
            .collect();
        assert_eq!(verbs, Command::NAMES);
    }

    #[test]
    fn unported_and_standalone_verbs_parse_to_their_own_name() {
        for verb in Command::UNPORTED_NAMES
            .into_iter()
            .chain(["version", "node", "doctor", "status"])
        {
            let cli = Cli::try_parse_from(["brigade", verb]).unwrap();
            assert_eq!(cli.command.name(), verb);
        }
    }

    #[test]
    fn security_subcommands_parse() {
        use crate::commands::security::SecurityCommand;

        let cli = Cli::try_parse_from([
            "brigade", "security", "scan", "--target", ".", "--policy", "ci", "--json",
        ])
        .unwrap();
        let Command::Security(sec) = cli.command else {
            panic!("expected security");
        };
        assert!(matches!(sec.command, SecurityCommand::Scan(_)));
    }

    #[test]
    fn partially_ported_verbs_route_unknown_subcommands_to_unported() {
        use crate::commands::work_verify::WorkVerifyCommand;

        let cli = Cli::try_parse_from([
            "brigade",
            "work",
            "verify",
            "future-subcmd",
            "--target",
            ".",
        ])
        .unwrap();
        let Command::Work(work_args) = cli.command else {
            panic!("expected work");
        };
        let WorkCommand::Verify(verify_args) = work_args.command else {
            panic!("expected work verify");
        };
        let WorkVerifyCommand::Unported(rest) = verify_args.command else {
            panic!("expected unported work verify subcommand");
        };
        assert_eq!(rest, ["future-subcmd", "--target", "."]);

        let cli = Cli::try_parse_from(["brigade", "work", "future-work-subcmd", "--target", "."])
            .unwrap();
        let Command::Work(work_args) = cli.command else {
            panic!("expected work");
        };
        let WorkCommand::Unported(rest) = work_args.command else {
            panic!("expected unported work subcommand");
        };
        assert_eq!(rest, ["future-work-subcmd", "--target", "."]);
    }
}
