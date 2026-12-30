//! `brigade proof challenge`: record a `SPEC_CHALLENGE` receipt and handoff.

use std::path::Path;
use std::time::Instant;

use brigade_memory::handoff::{DraftRequest, build_draft};
use brigade_work::json::shlex_quote;
use serde_json::{Value as JsonValue, json};

use super::adapter::seconds;
use super::check::banner;
use super::policy::{self, CheckerName, Policy, Target};
use super::receipt::{self, Envelope, Payload};
use super::util::{
    Completed, Report, RunError, os_error, random_hex6, rel_posix, round3, run_process, run_stamp,
    timestamp_seconds, write_file,
};
use super::{ProofChallengeArgs, require_target_dir};
use crate::CommandOutcome;
use crate::commands::json_pretty;
use crate::hooks::package::shlex_split;

const STDOUT_LOG: &str = "01-witness.stdout.log";
const STDERR_LOG: &str = "01-witness.stderr.log";

/// `shlex.split`, with its error text.
fn split_witness(command: &str) -> Result<Vec<String>, String> {
    // Only a dangling escape is completed by one more backslash.
    let dangling = || {
        ["\\", "\\\""]
            .iter()
            .any(|tail| shlex_split(&format!("{command}{tail}")).is_some())
    };
    let argv = shlex_split(command).ok_or_else(|| {
        if dangling() {
            "No escaped character"
        } else {
            "No closing quotation"
        }
    })?;
    if argv.is_empty() {
        return Err("witness command is empty".into());
    }
    Ok(argv)
}

fn run_witness(argv: &[String], root: &Path, timeout: i64) -> Result<Completed, String> {
    let failed = |code: i64, stderr: String| Completed {
        code,
        stdout: String::new(),
        stderr,
    };
    match run_process(argv, root, seconds(timeout), |_| {}) {
        Ok(done) => Ok(done),
        Err(RunError::Timeout { stdout, stderr, .. }) => Ok(Completed {
            code: 124,
            stdout,
            stderr: if stderr.is_empty() {
                format!("witness command timed out after {timeout}s")
            } else {
                stderr
            },
        }),
        Err(RunError::NotFound(text)) => Ok(failed(127, text)),
        Err(RunError::Os(text)) => Ok(failed(126, text)),
        Err(RunError::Decode(text)) => Err(text),
    }
}

struct Challenge {
    run_id: String,
    receipt: String,
    witness_exit_code: i64,
}

fn record(
    root: &Path,
    policy: &Policy,
    target: &Target,
    args: &ProofChallengeArgs,
) -> Result<Challenge, String> {
    let argv = split_witness(&args.witness_cmd)?;
    let run_id = format!("{}-proof-challenge-{}", run_stamp(), random_hex6()?);
    let run_dir = receipt::run_dir(root, &run_id);
    std::fs::create_dir_all(&run_dir)
        .map_err(|err| os_error(&err, &run_dir.display().to_string()))?;
    let started_at = timestamp_seconds();
    let started = Instant::now();
    let witness = run_witness(&argv, root, args.timeout)?;
    let duration = round3(started.elapsed().as_secs_f64());
    write_file(&run_dir.join(STDOUT_LOG), witness.stdout.as_bytes())?;
    write_file(&run_dir.join(STDERR_LOG), witness.stderr.as_bytes())?;
    let checker = &policy.checker;
    let lean = checker.name == CheckerName::Lean4;
    let solver = match checker.solver.as_str() {
        "" if lean => "lean4-kernel",
        solver => solver,
    };
    let mut payload = json!({
        "started_at": started_at,
        "completed_at": timestamp_seconds(),
        "duration_seconds": duration,
        "package": target.package,
        "harness_result": "undetermined",
        "trust_boundary": policy.trust_boundary,
        "trust_boundary_note": policy.trust_boundary_note,
        "checker": {
            "name": checker.name.as_str(),
            "pinned_version": checker.pinned_version,
            "solver": {"name": solver},
            "flags": [],
            "introspection_method": "brigade.proof_challenge.v1",
        },
        "challenge": {
            "summary": args.summary,
            "witness_cmd": args.witness_cmd,
            "witness_argv": argv,
            "witness_exit_code": witness.code,
            "stdout_log": STDOUT_LOG,
            "stderr_log": STDERR_LOG,
            "proposed_spec_delta": null,
        },
        "commands": [{
            "argv": argv,
            "cwd": root.display().to_string(),
            "exit_code": witness.code,
            "duration_seconds": duration,
            "stdout_log": STDOUT_LOG,
            "stderr_log": STDERR_LOG,
        }],
        "repro_cmd": [
            "brigade", "proof", "challenge", target.id,
            "--summary", args.summary,
            "--witness-cmd", args.witness_cmd,
            "--target", ".",
        ],
    });
    for key in [
        "observed_bounds",
        "observed_stubs",
        "observed_assumptions",
        "observed_axioms",
        "failed_checks",
        "counterexamples",
        "disallowed_bounds",
        "disallowed_stubs",
        "disallowed_assumptions",
        "disallowed_flags",
        "impl_backdoor_findings",
        "missing_targets",
        "spec_lock_violations",
        "build_config_violations",
        "policy_violations",
    ] {
        payload[key] = json!([]);
    }
    if lean {
        payload["module"] = json!(target.module);
        payload["declarations"] = json!(target.declarations);
    } else {
        payload["harness"] = json!(target.harness);
    }
    let JsonValue::Object(payload) = payload else {
        return Err("proof challenge payload is not an object".into());
    };
    let doc = receipt::build(
        payload,
        Envelope {
            run_id: &run_id,
            target_id: &target.id,
            status: "SPEC_CHALLENGE",
            digests: policy::digests(root, policy)?,
            git: policy::git_identity(root),
        },
    )?;
    let path = receipt::write(root, &doc)?;
    Ok(Challenge {
        run_id,
        receipt: rel_posix(&path, root),
        witness_exit_code: witness.code,
    })
}

/// Draft the review handoff in the target's inbox.
fn draft_handoff(
    root: &Path,
    args: &ProofChallengeArgs,
    challenge: &Challenge,
) -> Result<String, String> {
    let id = &args.target_id;
    let (summary, witness) = (&args.summary, &args.witness_cmd);
    let (receipt, code) = (&challenge.receipt, challenge.witness_exit_code);
    let repro_cmd = [
        "brigade",
        "proof",
        "challenge",
        id.as_str(),
        "--summary",
        summary.as_str(),
        "--witness-cmd",
        witness.as_str(),
        "--target",
        ".",
    ]
    .iter()
    .map(|arg| shlex_quote(arg))
    .collect::<Vec<_>>()
    .join(" ");
    let content = format!(
        "- target_id: {id}\n\
         - summary: {summary}\n\
         - repro_cmd: {repro_cmd}\n\
         - witness_cmd: {witness}\n\
         - witness_exit_code: {code}\n\
         - receipt: {receipt}\n\
         - failed_checks_or_goals: SPEC_CHALLENGE pending human spec/harness review\n\
         - observed_bounds_and_assumptions: see proof receipt observed_* fields\n\
         - tried_fixes_and_failures: agent stopped before editing locked harness\n\
         - next_hypothesis: human review required to re-pin harness or policy\n"
    );
    let title = format!("SPEC_CHALLENGE: {id}");
    let draft_id = format!("proof-challenge-{id}-{}", challenge.run_id);
    let facts = [format!("Proof challenge recorded for {id}.")];
    let evidence = [format!("Proof receipt: {receipt}")];
    build_draft(&DraftRequest {
        content: Some(&content),
        facts: &facts,
        evidence: &evidence,
        draft_id: Some(&draft_id),
        ..DraftRequest::new(root, &title, summary)
    })
    .map(|draft| rel_posix(&draft.path, root))
    .map_err(|err| err.to_string())
}

pub(super) fn run(args: &ProofChallengeArgs) -> CommandOutcome {
    let root = match require_target_dir(&args.target) {
        Ok(root) => root,
        Err(outcome) => return outcome,
    };
    let mut report = Report::default();
    let recorded = policy::load(&root).and_then(|policy| {
        let target = policy.target(&args.target_id)?;
        record(&root, &policy, target, args)
    });
    let challenge = match recorded {
        Ok(challenge) => challenge,
        Err(err) => return report.fail(&err),
    };
    // The receipt already blocks the gate, so a refused draft is not fatal.
    let handoff = match draft_handoff(&root, args, &challenge) {
        Ok(path) => Some(path),
        Err(err) => {
            report.err(format!("error: {err}"));
            None
        }
    };
    let doc: Payload = match receipt::load(&root, &challenge.run_id) {
        Ok(doc) => doc,
        Err(err) => return report.fail(&err),
    };
    if args.json {
        report.out(json_pretty(&json!({
            "run_id": challenge.run_id,
            "target_id": args.target_id,
            "status": "SPEC_CHALLENGE",
            "witness_exit_code": challenge.witness_exit_code,
            "receipt": challenge.receipt,
            "handoff": handoff,
        })));
        return report.finish(0);
    }
    banner(&doc, false, &mut report);
    report.out(format!("proof run: {}", challenge.run_id));
    report.out(format!("target: {}", args.target_id));
    report.out(format!(
        "witness_exit_code: {}",
        challenge.witness_exit_code
    ));
    report.out(format!("receipt: {}", challenge.receipt));
    if let Some(handoff) = handoff {
        report.out(format!("handoff: {handoff}"));
    }
    report.finish(0)
}
