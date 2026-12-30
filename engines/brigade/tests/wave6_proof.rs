//! `brigade proof` against temp copies of the shared ledger fixtures. Stub
//! `cargo`, `rustc` and `lake` scripts stand in for Kani and Lean 4.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;

const CARGO: &str = r#"#!/bin/sh
if [ "$1" = clean ]; then exit 0; fi
if [ "$2" = --version ]; then echo "cargo-kani ${STUB_KANI_VERSION:-0.61.0}"; exit 0; fi
mode=${STUB_MODE:-ok}
if grep -rq brigade_sanity src; then mode=${STUB_MUTANT:-fail}; fi
echo "Checking harness kani_proofs::balance_never_underflows..."
case $mode in
ok) printf ' ** 0 of 12 failed\nVERIFICATION:- SUCCESSFUL\n' ;;
fail) printf ' ** 1 of 12 failed\nVERIFICATION:- FAILED\n'; exit 1 ;;
zero) echo 'VERIFICATION:- SUCCESSFUL' ;;
sleep) exec sleep 30 ;;
esac
"#;

const RUSTC: &str = "#!/bin/sh\necho 'rustc 1.86.0 (stub)'\n";

const LAKE: &str = r#"#!/bin/sh
case "$*" in
--version) echo 'Lake version 5.0.0 (Lean version 4.14.0)' ;;
'env lean --version') echo 'Lean (version 4.14.0, stub)' ;;
build*) echo done ;;
'env lean4checker'*)
  case $STUB_RECHECK in
  pass) echo ok ;;
  fail) echo 'kernel mismatch' >&2; exit 1 ;;
  *) echo 'lean4checker: command not found' >&2; exit 127 ;;
  esac ;;
'env lean '*) echo "BRIGADE_LEAN_AUDIT_JSON:$STUB_AUDIT" ;;
esac
"#;

struct Fixture {
    _temp: TempDir,
    base: PathBuf,
    repo: PathBuf,
}

struct Output {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Output {
    fn json(&self) -> JsonValue {
        serde_json::from_str(&self.stdout)
            .unwrap_or_else(|err| panic!("{err}: {} {}", self.stdout, self.stderr))
    }

    #[track_caller]
    fn expect(self, code: i32, needle: &str) -> Output {
        let text = format!("{}\n{}", self.stdout, self.stderr);
        assert_eq!(self.code, code, "{text}");
        assert!(text.contains(needle), "missing {needle:?} in {text}");
        self
    }
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &dest);
        } else {
            std::fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn link_tool(bin: &Path, name: &str) {
    let path = std::env::var_os("PATH").unwrap();
    let found = std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| panic!("{name} is not on PATH"));
    std::os::unix::fs::symlink(found, bin.join(name)).unwrap();
}

impl Fixture {
    /// A committed fixture on a branch off `main`, after `edit`.
    fn new(name: &str, edit: impl FnOnce(&Path)) -> Fixture {
        let temp = TempDir::new().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let repo = base.join("repo");
        for dir in ["tools", "stubs", "home", "tmp"] {
            std::fs::create_dir(base.join(dir)).unwrap();
        }
        for tool in ["git", "sh", "grep", "sleep"] {
            link_tool(&base.join("tools"), tool);
        }
        for (stub, text) in [("cargo", CARGO), ("rustc", RUSTC), ("lake", LAKE)] {
            let path = base.join("stubs").join(stub);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
        }
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/proof");
        copy_tree(&source.join(name), &repo);
        edit(&repo);
        let fixture = Fixture {
            _temp: temp,
            base,
            repo,
        };
        fixture.git(&["init", "-q", "-b", "main"]);
        fixture.commit();
        fixture.git(&["checkout", "-q", "-b", "work"]);
        fixture
    }

    fn kani() -> Fixture {
        Fixture::new("kani-ledger", |_| {})
    }

    fn command(&self, program: impl AsRef<std::ffi::OsStr>, stubs: bool) -> Command {
        let mut dirs = vec![self.base.join("tools")];
        if stubs {
            dirs.insert(0, self.base.join("stubs"));
        }
        let mut command = Command::new(program);
        command
            .current_dir(&self.repo)
            .env_clear()
            .env("PATH", std::env::join_paths(dirs).unwrap())
            .env("HOME", self.base.join("home"))
            .env("TMPDIR", self.base.join("tmp"))
            .env("GIT_CONFIG_NOSYSTEM", "1");
        for role in ["AUTHOR", "COMMITTER"] {
            command.env(format!("GIT_{role}_NAME"), "Fixture");
            command.env(format!("GIT_{role}_EMAIL"), "fixture@example.com");
        }
        command
    }

    fn git(&self, args: &[&str]) {
        let git = self.base.join("tools/git");
        let output = self.command(git, false).args(args).output().unwrap();
        assert!(output.status.success(), "git {args:?}: {output:?}");
    }

    fn commit(&self) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "fixture"]);
    }

    fn append(&self, rel: &str, text: &str) {
        let path = self.repo.join(rel);
        let old = std::fs::read_to_string(&path).unwrap();
        std::fs::write(path, old + text).unwrap();
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)], stubs: bool) -> Output {
        let output = self
            .command(env!("CARGO_BIN_EXE_brigade"), stubs)
            .arg("proof")
            .args(args)
            .envs(env.iter().copied())
            .output()
            .unwrap();
        Output {
            code: output.status.code().unwrap(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }

    fn proof(&self, args: &[&str]) -> Output {
        self.run(args, &[], true)
    }

    fn receipts(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.repo.join(".brigade/proof/runs"))
            .into_iter()
            .flatten()
            .map(|entry| entry.unwrap().path().join("receipt.json"))
            .filter(|path| path.is_file())
            .collect()
    }
}

fn edit_policy(repo: &Path, edit: impl FnOnce(&mut JsonValue)) {
    let path = repo.join(".brigade/proof-policy.json");
    let mut policy = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    edit(&mut policy);
    std::fs::write(path, policy.to_string()).unwrap();
}

#[test]
fn a_proved_target_passes_check_gate_and_doctor() {
    let fixture = Fixture::kani();
    fixture
        .proof(&["gate"])
        .expect(1, "missing_receipt: balance_never_underflows");
    let checked = fixture.proof(&["check", "--json"]).json();
    assert_eq!(checked["results"][0]["status"], "PROVED");
    fixture.proof(&["gate"]).expect(0, "GATE: PASS");
    fixture.proof(&["gate", "--format", "markdown"]).expect(
        0,
        "| balance_never_underflows | PROVED | yes | incremental | successful | yes | yes |",
    );
    let doctor = fixture.proof(&["doctor", "--json"]).json();
    assert_eq!(doctor["ready"], true);
    assert_eq!(doctor["summary"]["failed"], 0);
}

#[test]
fn a_missing_toolchain_exits_2_and_writes_no_receipt() {
    let fixture = Fixture::kani();
    let commands: [&[&str]; 3] = [&["check"], &["gate", "--verify-fresh"], &["sanity"]];
    for args in commands {
        fixture.run(args, &[], false).expect(
            2,
            "error: cargo kani unavailable: [Errno 2] No such file or directory: 'cargo'",
        );
    }
    assert!(fixture.receipts().is_empty());
    let lean = Fixture::new("lean4-ledger", |_| {});
    lean.run(&["check"], &[], false)
        .expect(2, "error: lean unavailable:");
    assert!(lean.receipts().is_empty());
}

#[test]
fn unproved_runs_never_pass() {
    let fixture = Fixture::kani();
    for (mode, status) in [
        ("fail", "UNPROVED"),
        ("zero", "UNPROVED"),
        ("sleep", "TIMEOUT"),
    ] {
        fixture
            .run(&["check", "--timeout", "2"], &[("STUB_MODE", mode)], true)
            .expect(1, &format!("STATUS: {status}"));
        fixture.proof(&["gate"]).expect(1, "GATE: FAIL");
    }
    fixture
        .run(&["check"], &[("STUB_KANI_VERSION", "0.60.0")], true)
        .expect(1, "violation: kani_version_mismatch");
}

const KEY: &str = ".brigade/receipt-signing-key";

fn edit_receipt(path: &Path, edit: impl FnOnce(&mut JsonValue)) {
    let mut receipt = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    edit(&mut receipt);
    std::fs::write(path, serde_json::to_string_pretty(&receipt).unwrap()).unwrap();
}

#[test]
fn a_signed_receipt_needs_the_local_key_and_its_signature() {
    let fixture = Fixture::kani();
    let key = fixture.repo.join(KEY);
    std::fs::write(&key, "11".repeat(32)).unwrap();
    fixture.proof(&["check"]).expect(0, "PROVED");
    let path = fixture.receipts().remove(0);
    let signed = std::fs::read_to_string(&path).unwrap();
    assert!(signed.contains("\"signature\""), "{signed}");
    fixture.proof(&["gate"]).expect(0, "GATE: PASS");

    let refused = |reason: &str| {
        fixture
            .proof(&["gate"])
            .expect(1, "receipt_invalid: balance_never_underflows: ")
            .expect(1, reason);
        fixture
            .proof(&["doctor"])
            .expect(1, "[FAIL] proof: receipts");
    };
    edit_receipt(&path, |receipt| {
        receipt["digests"]["signature"] = json!("0".repeat(64));
    });
    refused("signature does not match the local key");
    std::fs::write(&path, &signed).unwrap();
    edit_receipt(&path, |receipt| {
        receipt["digests"]["key_id"] = json!("00000000");
    });
    refused("key_id '00000000' does not match local key");
    std::fs::write(&path, &signed).unwrap();
    edit_receipt(&path, |receipt| {
        let digests = receipt["digests"].as_object_mut().unwrap();
        digests.remove("signature");
        digests.remove("key_id");
    });
    refused("unsigned but a local receipt signing key is configured");
    std::fs::write(&path, &signed).unwrap();
    std::fs::write(&key, "22".repeat(32)).unwrap();
    refused("does not match local key");
    std::fs::remove_file(&key).unwrap();
    refused("signed but no local receipt signing key is configured");
}

#[test]
fn links_that_leave_the_repository_are_refused() {
    let fixture = Fixture::kani();
    let outside = fixture.base.join("outside.rs");
    std::fs::write(&outside, "pub fn outside() {}\n").unwrap();
    let missing = fixture.base.join("missing.rs");
    // The last link only leaves the repository through a second link.
    let hop = fixture.repo.join("docs-hop");
    std::os::unix::fs::symlink("../missing.rs", &hop).unwrap();
    let targets = [
        outside,
        missing,
        PathBuf::from("../../missing.rs"),
        PathBuf::from("../docs-hop"),
    ];
    for target in &targets {
        let link = fixture.repo.join("src/linked.rs");
        std::os::unix::fs::symlink(target, &link).unwrap();
        for command in ["check", "gate", "sanity"] {
            fixture
                .proof(&[command])
                .expect(2, "error: glob matched path resolves outside target root: ");
        }
        fixture.proof(&["doctor"]).expect(
            1,
            "[FAIL] proof: policy: glob matched path resolves outside",
        );
        std::fs::remove_file(link).unwrap();
    }
    std::fs::remove_file(hop).unwrap();
    for target in &targets[..2] {
        let link = fixture.repo.join("notes.link");
        std::os::unix::fs::symlink(target, &link).unwrap();
        fixture
            .proof(&["sanity"])
            .expect(2, "error: symlink escapes target root: notes.link");
        std::fs::remove_file(link).unwrap();
    }
    assert!(fixture.receipts().is_empty());
    let left = std::fs::read_dir(fixture.base.join("tmp")).unwrap().count();
    assert_eq!(left, 0, "temp workspaces are removed");

    // A dangling link that stays inside the repository is not an escape.
    std::os::unix::fs::symlink("absent.txt", fixture.repo.join("notes.link")).unwrap();
    fixture.proof(&["sanity"]).expect(0, "STATUS: SANITY_PASS");
}

#[test]
fn bootstrap_needs_a_committed_policy_that_the_base_lacks() {
    let mut policy = Vec::new();
    let fixture = Fixture::new("kani-ledger", |repo| {
        let path = repo.join(".brigade/proof-policy.json");
        policy = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
    });
    let path = fixture.repo.join(".brigade/proof-policy.json");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, policy).unwrap();
    fixture
        .proof(&["gate", "--allow-bootstrap"])
        .expect(1, "bootstrap requires a clean committed worktree");
    fixture.commit();
    fixture.proof(&["check"]).expect(1, "policy_lock_violation");
    fixture
        .proof(&["check", "--allow-bootstrap"])
        .expect(0, "lock_mode: bootstrap");
    fixture
        .proof(&["gate", "--allow-bootstrap"])
        .expect(0, "LOCK MODE: bootstrap");
    fixture.proof(&["gate"]).expect(1, "policy_lock_violation");

    let existing = Fixture::kani();
    existing
        .proof(&["gate", "--allow-bootstrap"])
        .expect(1, "bootstrap_not_allowed: base ref 'main' already has");
}

#[test]
fn verify_fresh_reruns_the_checker_and_the_summary_is_always_written() {
    let fixture = Fixture::kani();
    let summary = fixture.base.join("out/summary.md");
    let args = [
        "gate",
        "--verify-fresh",
        "--summary-out",
        summary.to_str().unwrap(),
    ];
    fixture.proof(&args).expect(0, "GATE: PASS");
    let text = std::fs::read_to_string(&summary).unwrap();
    assert!(text.contains("**Gate Status:** PASS"), "{text}");
    fixture
        .run(&args, &[("STUB_MODE", "fail")], true)
        .expect(1, "fresh_check_failed: balance_never_underflows");
    let text = std::fs::read_to_string(&summary).unwrap();
    assert!(text.contains("**Gate Status:** FAIL"), "{text}");
    assert_eq!(fixture.receipts().len(), 2);

    std::fs::write(fixture.repo.join("notes.txt"), "x").unwrap();
    fixture
        .proof(&args)
        .expect(1, "verify_fresh_requires_clean_worktree");
    assert_eq!(fixture.receipts().len(), 2, "a dirty tree runs no check");
}

#[test]
fn an_invalid_policy_is_refused() {
    let fixture = Fixture::kani();
    let policy = fixture.repo.join(".brigade/proof-policy.json");
    for text in [Some("{nope"), Some("[]"), Some("{}"), None] {
        std::fs::remove_file(&policy).unwrap();
        if let Some(text) = text {
            std::fs::write(&policy, text).unwrap();
        } else {
            std::os::unix::fs::symlink("elsewhere.json", &policy).unwrap();
        }
        for command in ["check", "gate", "sanity"] {
            fixture.proof(&[command]).expect(2, "error: ");
        }
        fixture.proof(&["doctor"]).expect(1, "[FAIL] proof: policy");
    }
}

#[test]
fn changed_locked_files_block_until_a_repin_is_allowed() {
    let fixture = Fixture::kani();
    fixture.append("Cargo.toml", "\n# changed\n");
    fixture.commit();
    let violation = "build_config_lock_violation: Cargo.toml";
    fixture.proof(&["check"]).expect(1, violation);
    fixture.proof(&["gate"]).expect(1, violation);
    fixture.proof(&["doctor"]).expect(1, "[FAIL] proof: lock");
    fixture
        .proof(&["check", "--allow-repin"])
        .expect(0, "PROVED");
    fixture
        .proof(&["gate", "--allow-repin"])
        .expect(0, "locked modified (build_config): Cargo.toml");
    fixture
        .proof(&["gate", "--allow-repin", "--allow-bootstrap"])
        .expect(2, "mutually exclusive");
}

#[test]
fn an_implementation_backdoor_is_a_policy_violation() {
    let fixture = Fixture::new("kani-ledger", |repo| {
        let text = "pub fn a() { unsafe {} }\n// unsafe in a comment is fine\n";
        let path = repo.join("src/ledger.rs");
        let old = std::fs::read_to_string(&path).unwrap();
        std::fs::write(path, old + text).unwrap();
    });
    fixture.proof(&["check"]).expect(
        1,
        "violation: impl_backdoor_finding: unsafe_in_impl: src/ledger.rs:4",
    );
}

#[test]
fn stale_or_edited_receipts_fail_the_gate() {
    let fixture = Fixture::kani();
    fixture.proof(&["check"]).expect(0, "PROVED");
    let path = fixture.receipts().remove(0);
    let sealed = std::fs::read_to_string(&path).unwrap();
    let forged = sealed.replace(
        "\"cache_mode\": \"incremental\"",
        "\"cache_mode\": \"clean\"",
    );
    assert_ne!(sealed, forged);
    std::fs::write(&path, forged).unwrap();
    fixture.proof(&["gate"]).expect(1, "GATE: FAIL");
    std::fs::write(&path, sealed).unwrap();
    fixture.proof(&["gate"]).expect(0, "GATE: PASS");

    let log = path.with_file_name("01-cargo-kani.stdout.log");
    let output = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, format!("{output}extra\n")).unwrap();
    fixture.proof(&["gate"]).expect(1, "GATE: FAIL");
    std::fs::write(&log, output).unwrap();

    fixture.append("src/ledger.rs", "// changed\n");
    fixture.commit();
    fixture.proof(&["gate"]).expect(
        1,
        "stale_receipt: balance_never_underflows: digests_input.impl_digest",
    );
}

#[test]
fn a_dirty_worktree_is_never_mergeable() {
    let fixture = Fixture::kani();
    std::fs::write(fixture.repo.join("notes.txt"), "x").unwrap();
    fixture.proof(&["check"]).expect(0, "PROVED");
    fixture
        .proof(&["gate"])
        .expect(1, "dirty_worktree: notes.txt");
    fixture
        .proof(&["gate", "--allow-dirty"])
        .expect(1, "GATE: DRY-RUN PASS (not mergeable; dirty worktree)");
}

#[test]
fn a_challenge_records_the_witness_and_blocks_the_gate() {
    let fixture = Fixture::kani();
    fixture.proof(&["check"]).expect(0, "PROVED");
    // Challenge timestamps have one-second resolution.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let out = fixture
        .proof(&[
            "challenge",
            "balance_never_underflows",
            "--summary",
            "spec is too weak",
            "--witness-cmd",
            "sh -c 'echo seen; exit 3'",
            "--json",
        ])
        .json();
    assert_eq!(out["status"], "SPEC_CHALLENGE");
    assert_eq!(out["witness_exit_code"], 3);
    let handoff = fixture.repo.join(out["handoff"].as_str().unwrap());
    let handoff = std::fs::read_to_string(handoff).unwrap();
    assert!(handoff.contains("- witness_exit_code: 3"), "{handoff}");
    fixture
        .proof(&["gate"])
        .expect(1, "spec_challenge: balance_never_underflows");
}

#[test]
fn sanity_mutates_only_the_temp_copy() {
    let fixture = Fixture::kani();
    let source = fixture.repo.join("src/ledger.rs");
    let before = std::fs::read(&source).unwrap();
    let out = fixture.proof(&["sanity", "--json"]).json();
    assert_eq!(out["status"], "SANITY_PASS", "{out}");
    let sanity = &out["targets"][0]["sanity"];
    assert_eq!(sanity["false_control"]["status"], "pass");
    assert_eq!(sanity["body_break"]["status"], "pass");
    assert_eq!(sanity["real_repo_tree_unchanged"], true);

    let vacuous = [("STUB_MUTANT", "ok")];
    fixture
        .run(&["sanity"], &vacuous, true)
        .expect(1, "sanity_failure: body_break_mutation_survived");
    assert_eq!(std::fs::read(&source).unwrap(), before);
    let left = std::fs::read_dir(fixture.base.join("tmp")).unwrap().count();
    assert_eq!(left, 0, "temp workspaces are removed");
    fixture
        .proof(&["gate"])
        .expect(1, "missing_receipt: balance_never_underflows");
}

fn lean_audit(axioms: &[&str], signature: &str) -> String {
    json!({"declarations": [{
        "name": "Ledger.transfer_preserves_total",
        "found": true,
        "kind": "theorem",
        "type_expr": signature,
        "axioms": axioms,
        "implemented_by": [],
        "extern_decls": [],
    }]})
    .to_string()
}

fn lean_fixture(edit: impl FnOnce(&mut JsonValue)) -> Fixture {
    // sha256 of "statement".
    let digest = "sha256:b111c6e1d318f203063e5c16bab43c108326af0aa2f7b65760c95547a43dbe52";
    Fixture::new("lean4-ledger", |repo| {
        edit_policy(repo, |policy| {
            policy["required_targets"][0]["expected_type_digests"] =
                json!({"Ledger.transfer_preserves_total": digest});
            edit(policy);
        });
    })
}

#[test]
fn a_required_kernel_recheck_must_pass() {
    let fixture = lean_fixture(|policy| {
        policy["checker"]["kernel_recheck"]["required_for_gate"] = json!(true);
    });
    let audit = lean_audit(&["propext"], "statement");
    for (recheck, violation) in [
        ("", "kernel_recheck_unavailable: lean4checker not found"),
        ("fail", "kernel_recheck_failed: lean4checker exit=1"),
    ] {
        let env = [("STUB_AUDIT", audit.as_str()), ("STUB_RECHECK", recheck)];
        fixture
            .run(&["check", "--clean"], &env, true)
            .expect(1, violation);
        fixture
            .run(&["gate"], &env, true)
            .expect(1, "kernel_recheck_required: ledger_conservation");
    }
    fixture
        .proof(&["doctor"])
        .expect(1, "[FAIL] proof: kernel-recheck");
    let env = [("STUB_AUDIT", audit.as_str()), ("STUB_RECHECK", "pass")];
    fixture
        .run(&["check", "--clean"], &env, true)
        .expect(0, "kernel_recheck=pass");
    fixture.run(&["gate"], &env, true).expect(0, "GATE: PASS");
}

#[test]
fn lean_targets_need_the_pinned_statement_and_allowed_axioms() {
    let fixture = lean_fixture(|_| {});
    let proved = lean_audit(&["propext"], "statement");
    fixture
        .run(&["check"], &[("STUB_AUDIT", &proved)], true)
        .expect(0, "STATUS: PROVED");
    let changed = lean_audit(&["propext"], "another statement");
    fixture
        .run(&["check"], &[("STUB_AUDIT", &changed)], true)
        .expect(1, "violation: declaration_type_digest_mismatch");
    let sorry = lean_audit(&["sorryAx"], "statement");
    fixture
        .run(&["check"], &[("STUB_AUDIT", &sorry)], true)
        .expect(1, "violation: disallowed_axiom: sorryAx");
    fixture
        .run(&["check"], &[("STUB_AUDIT", "not json")], true)
        .expect(1, "violation: lean_audit_parse_error");
    fixture
        .proof(&["sanity"])
        .expect(2, "currently supported for 'kani' policies only");
}
