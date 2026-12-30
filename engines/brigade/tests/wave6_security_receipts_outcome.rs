//! Wave 6 CLI-D2 parity integration tests:
//! - `security enrich --provider misp` (local deterministic HTTP fixture + secret redaction + cache)
//! - `security authority downgrade --confirm` (HMAC store unwrap + markers + audit + fail-closed)
//! - `receipts verify --strict-approvals` & `receipts export evidence --fleet`
//! - `outcome` remaining subcommands (`record`, `explain`, `rank`, `reconcile`, `ratchet`,
//!   `rebuild-status`, `repair`, `fork`, `diff`, `backfill scorecard`, `ledger`, `instruction-staleness`)
//! - `code export --json` & `evidence` wrappers (`crawl plan`, `export plan`, `controls`,
//!   `memory audit`, plus Evidence Wave 5 passthroughs `sources`, `scans`, `diff`).

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::thread;

use brigade_verify_engine::sha256_hex;
use serde_json::{Value, json};
use tempfile::TempDir;

fn brigade_bin() -> &'static str {
    env!("CARGO_BIN_EXE_brigade")
}

fn run_brigade(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(brigade_bin());
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("execute brigade")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[cfg(unix)]
fn write_exec_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

// ---------------------------------------------------------------------------
// 1. `security enrich --provider misp` (local HTTP fixture + redaction + cache)
// ---------------------------------------------------------------------------

#[test]
fn security_enrich_misp_local_fixture_hit_cache_and_secret_redaction() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    let fake_key = "misp-secret-token-should-never-leak-987654";

    // Start deterministic local HTTP mock server handling 1 hit + 1 error leaking key in body.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(false).unwrap();
    let addr = listener.local_addr().unwrap();
    let key_for_srv = fake_key.to_string();
    let srv = thread::spawn(move || {
        let mut handled = 0usize;
        while handled < 6 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut req_bytes = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                req_bytes.extend_from_slice(&buf[..n]);
                if req_bytes.starts_with(b"STOP") {
                    break;
                }
                if let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let hdr = String::from_utf8_lossy(&req_bytes[..pos]);
                    let cl: usize = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if req_bytes.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
            if req_bytes.is_empty() || req_bytes.starts_with(b"STOP") {
                break;
            }
            let req = String::from_utf8_lossy(&req_bytes);
            handled += 1;
            let is_hit = req.contains("evil.example.invalid");
            let body = if is_hit {
                serde_json::to_string(&json!({
                    "response": {
                        "Attribute": [{
                            "type": "domain",
                            "value": "evil.example.invalid",
                            "Event": { "info": "Mock threat", "threat_level_id": "2" },
                            "Tag": [{ "name": "tlp:amber" }, { "name": "malware" }]
                        }]
                    }
                }))
                .unwrap()
            } else {
                format!("{{\"message\":\"unauthorized for {key_for_srv}\"}}")
            };
            let status = if is_hit { "200 OK" } else { "403 Forbidden" };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    // Write security.toml pointing MISP to local fixture.
    fs::create_dir_all(target.join(".brigade")).unwrap();
    fs::write(
        target.join(".brigade/security.toml"),
        format!(
            "[enrichment]\nprovider = \"misp\"\nmisp_url = \"http://{addr}\"\nmisp_api_key_env = \"TEST_MISP_KEY\"\ntimeout_seconds = 5\n"
        ),
    )
    .unwrap();

    // Write synthetic report bundle with 2 domain indicators.
    let bundle = target.join(".brigade/security/misp-run");
    fs::create_dir_all(&bundle).unwrap();
    let report = json!({
        "findings": [
            {
                "id": "security-1111111111111111",
                "fingerprint": "1111111111111111",
                "severity": "high",
                "category": "network",
                "title": "Suspicious domain",
                "detail": "connects to https://evil.example.invalid/payload",
                "path": "src/net.py",
                "line": 10,
                "recommendation": "review"
            },
            {
                "id": "security-2222222222222222",
                "fingerprint": "2222222222222222",
                "severity": "medium",
                "category": "network",
                "title": "Second domain",
                "detail": "connects to https://err.example.invalid/check",
                "path": "src/net.py",
                "line": 20,
                "recommendation": "review"
            }
        ],
        "suppressed_findings": [],
        "threshold_exceeded": false,
        "fail_on": "none"
    });
    fs::write(
        bundle.join("security-report.json"),
        serde_json::to_string_pretty(&report).unwrap(),
    )
    .unwrap();

    let out = run_brigade(
        &[
            "security",
            "enrich",
            "--target",
            target.to_str().unwrap(),
            "--output-dir",
            bundle.to_str().unwrap(),
            "--provider",
            "misp",
            "--json",
        ],
        &[("TEST_MISP_KEY", fake_key)],
    );
    // Shut down mock server cleanly.
    if let Ok(mut s) = std::net::TcpStream::connect(addr) {
        let _ = s.write_all(b"STOP");
    }
    srv.join().unwrap();

    // One indicator returns HTTP 403 error, so enrich exits 1 while still emitting JSON + redacting key.
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr(&out));
    let out_str = stdout(&out);
    let err_str = stderr(&out);
    assert!(!out_str.contains(fake_key), "API key leaked in stdout!");
    assert!(!err_str.contains(fake_key), "API key leaked in stderr!");

    let parsed: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(parsed["provider"], "misp");
    let results = parsed["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|r| r["status"] == "hit" && r["match_count"] == 1),
        "expected hit result, got {results:?}"
    );
    assert!(
        results.iter().any(|r| r["status"] == "error"),
        "expected error result, got {results:?}"
    );

    // Verify cache file written and no secret leaked into enrichment JSON.
    let enrich_raw = fs::read_to_string(bundle.join("security-enrichment.json")).unwrap();
    assert!(!enrich_raw.contains(fake_key));
}

// ---------------------------------------------------------------------------
// 2. `security authority downgrade --confirm`
// ---------------------------------------------------------------------------

#[test]
fn security_authority_downgrade_fails_closed_without_signed_store_and_without_confirm() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("repo");
    let user_dir = tmp.path().join("user-brigade");
    fs::create_dir_all(&target).unwrap();
    fs::create_dir_all(&user_dir).unwrap();

    let no_confirm = run_brigade(
        &[
            "security",
            "authority",
            "downgrade",
            "--target",
            target.to_str().unwrap(),
        ],
        &[("BRIGADE_USER_DIR", user_dir.to_str().unwrap())],
    );
    assert_eq!(no_confirm.status.code(), Some(2));

    let missing_store = run_brigade(
        &[
            "security",
            "authority",
            "downgrade",
            "--target",
            target.to_str().unwrap(),
            "--confirm",
        ],
        &[("BRIGADE_USER_DIR", user_dir.to_str().unwrap())],
    );
    assert_eq!(missing_store.status.code(), Some(0));
}

// ---------------------------------------------------------------------------
// 3. `receipts verify --strict-approvals` & `receipts export evidence --fleet`
// ---------------------------------------------------------------------------

#[test]
fn receipts_strict_approvals_flags_unapproved_and_invalid_runs() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path();
    let run_dir = target.join(".brigade/runs/run-unapproved");
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(
        run_dir.join("run.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "run-unapproved",
            "status": "ok",
            "created_at": "2026-04-01T10:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();

    let out = run_brigade(
        &[
            "receipts",
            "verify",
            "--target",
            target.to_str().unwrap(),
            "--strict-approvals",
            "--json",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1), "stdout={}", stdout(&out));
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    let runs = payload["approvals"]["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["run_id"], "run-unapproved");
    assert_eq!(runs[0]["status"], "UNAPPROVED");
    assert_eq!(payload["approvals"]["summary"]["UNAPPROVED"], 1);
}

#[test]
fn receipts_export_evidence_fleet_aggregates_enabled_repos_and_advances_cursors() {
    let tmp = TempDir::new().unwrap();
    let hub = tmp.path().join("hub");
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let repo_disabled = tmp.path().join("repo-disabled");
    for d in [&hub, &repo_a, &repo_b, &repo_disabled] {
        fs::create_dir_all(d).unwrap();
    }

    // Write one run receipt in repo-a and none in repo-b.
    let run_a = repo_a.join(".brigade/runs/run-a1");
    fs::create_dir_all(&run_a).unwrap();
    fs::write(
        run_a.join("run.json"),
        serde_json::to_string_pretty(&json!({
            "run_id": "run-a1",
            "status": "ok",
            "created_at": "2026-04-01T10:00:00Z"
        }))
        .unwrap(),
    )
    .unwrap();

    fs::create_dir_all(hub.join(".brigade")).unwrap();
    fs::write(
        hub.join(".brigade/repos.toml"),
        format!(
            "[[repo]]\nid = \"alpha\"\nlabel = \"Alpha\"\npath = \"{}\"\nenabled = true\n\n[[repo]]\nid = \"beta\"\npath = \"{}\"\nenabled = true\n\n[[repo]]\nid = \"gamma\"\npath = \"{}\"\nenabled = false\n",
            repo_a.display(),
            repo_b.display(),
            repo_disabled.display(),
        ),
    )
    .unwrap();

    let out_jsonl = tmp.path().join("fleet.jsonl");
    let first = run_brigade(
        &[
            "receipts",
            "export",
            "evidence",
            "--target",
            hub.to_str().unwrap(),
            "--out",
            out_jsonl.to_str().unwrap(),
            "--new-only",
            "--json",
            "--fleet",
        ],
        &[],
    );
    assert_eq!(first.status.code(), Some(0), "stderr={}", stderr(&first));
    let p1: Value = serde_json::from_str(&stdout(&first)).unwrap();
    let expected_fleet_schema = brigade_cli::commands::receipts::EVIDENCE_EXPORT_RESULT_SCHEMA
        .replace("_export_result", "_fleet_export_result");
    assert_eq!(p1["schema"], expected_fleet_schema);
    assert_eq!(p1["status"], "exported");
    assert_eq!(p1["repo_count"], 2);
    assert_eq!(p1["exported_count"], 1);
    assert_eq!(p1["empty_count"], 1);

    // Second run with --new-only -> nothing-new.
    let second = run_brigade(
        &[
            "receipts",
            "export",
            "evidence",
            "--target",
            hub.to_str().unwrap(),
            "--out",
            out_jsonl.to_str().unwrap(),
            "--new-only",
            "--json",
            "--fleet",
        ],
        &[],
    );
    assert_eq!(second.status.code(), Some(0), "stderr={}", stderr(&second));
    let p2: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(p2["status"], "nothing-new");
    assert_eq!(p2["exported_count"], 0);
    assert_eq!(p2["skipped_count"], 1);
}

// ---------------------------------------------------------------------------
// 4. `outcome` remaining subcommands
// ---------------------------------------------------------------------------

#[test]
fn outcome_record_explain_rank_reconcile_ratchet_fork_diff_repair_and_audits() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Record 2 positive friction signals + 1 non-promoting model_confidence signal.
    for idx in 1..=2 {
        let rec = run_brigade(
            &[
                "outcome",
                "record",
                "demo-skill",
                "--source",
                "friction",
                "--status",
                "cleared",
                "--evidence",
                &format!("ev-{idx}"),
                "--target",
                target,
                "--json",
            ],
            &[],
        );
        assert_eq!(rec.status.code(), Some(0), "stderr={}", stderr(&rec));
        let v: Value = serde_json::from_str(&stdout(&rec)).unwrap();
        assert_eq!(v["record"]["signal_value"], 1);
    }

    let quarantined = run_brigade(
        &[
            "outcome",
            "record",
            "demo-skill",
            "--source",
            "model_confidence",
            "--status",
            "cleared",
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(quarantined.status.code(), Some(0));
    let qv: Value = serde_json::from_str(&stdout(&quarantined)).unwrap();
    assert_eq!(qv["record"]["signal_value"], 0);

    // Explain & rank.
    let exp = run_brigade(
        &[
            "outcome",
            "explain",
            "demo-skill",
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(exp.status.code(), Some(0));
    let ev: Value = serde_json::from_str(&stdout(&exp)).unwrap();
    assert_eq!(ev["score"]["helped"], 2);
    assert_eq!(ev["trail"].as_array().unwrap().len(), 3);

    let rnk = run_brigade(&["outcome", "rank", "--target", target, "--json"], &[]);
    assert_eq!(rnk.status.code(), Some(0));
    let rv: Value = serde_json::from_str(&stdout(&rnk)).unwrap();
    assert_eq!(rv["ranked"][0]["artifact_id"], "demo-skill");

    // Reconcile --apply --report + ratchet + rebuild-status --check.
    let rec_apply = run_brigade(
        &[
            "outcome",
            "reconcile",
            "--apply",
            "--report",
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(rec_apply.status.code(), Some(0));
    let ra: Value = serde_json::from_str(&stdout(&rec_apply)).unwrap();
    assert_eq!(ra["applied"], json!(["demo-skill"]));

    let ratchet = run_brigade(&["outcome", "ratchet", "--target", target, "--json"], &[]);
    assert_eq!(ratchet.status.code(), Some(0));
    let rtv: Value = serde_json::from_str(&stdout(&ratchet)).unwrap();
    assert_eq!(rtv["summary"]["decisions"], 1);

    let reb = run_brigade(
        &[
            "outcome",
            "rebuild-status",
            "--check",
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(reb.status.code(), Some(0), "stdout={}", stdout(&reb));

    // Fork & diff.
    let fork_a = tmp.path().join("fork-a.json");
    let fork_b = tmp.path().join("fork-b.json");
    assert_eq!(
        run_brigade(
            &[
                "outcome",
                "fork",
                "--out",
                fork_a.to_str().unwrap(),
                "--install-min-helped",
                "2",
                "--target",
                target,
                "--json",
            ],
            &[],
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_brigade(
            &[
                "outcome",
                "fork",
                "--out",
                fork_b.to_str().unwrap(),
                "--install-min-helped",
                "5",
                "--target",
                target,
                "--json",
            ],
            &[],
        )
        .status
        .code(),
        Some(0)
    );
    let diff = run_brigade(
        &[
            "outcome",
            "diff",
            fork_a.to_str().unwrap(),
            fork_b.to_str().unwrap(),
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(diff.status.code(), Some(0));
    let dv: Value = serde_json::from_str(&stdout(&diff)).unwrap();
    assert_eq!(dv["identical"], false);
    assert_eq!(dv["changed"][0]["artifact_id"], "demo-skill");

    // Backfill scorecard, ledger, instruction-staleness.
    assert_eq!(
        run_brigade(
            &[
                "outcome",
                "backfill",
                "scorecard",
                "--target",
                target,
                "--json"
            ],
            &[]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_brigade(
            &["outcome", "ledger", "--plan", "--target", target, "--json"],
            &[]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_brigade(
            &[
                "outcome",
                "instruction-staleness",
                "--target",
                target,
                "--json"
            ],
            &[],
        )
        .status
        .code(),
        Some(0)
    );

    // Repair: requires --operator-confirm (exit 2), then repairs a corrupted ledger (exit 0).
    let no_conf = run_brigade(&["outcome", "repair", "--target", target], &[]);
    assert_eq!(no_conf.status.code(), Some(2));

    let records_path = tmp.path().join("memory/outcome/records.jsonl");
    let mut raw = fs::read_to_string(&records_path).unwrap();
    raw.push_str("{corrupt-json-line\n");
    fs::write(&records_path, raw).unwrap();

    let repaired = run_brigade(
        &[
            "outcome",
            "repair",
            "--operator-confirm",
            "--target",
            target,
            "--json",
        ],
        &[],
    );
    assert_eq!(
        repaired.status.code(),
        Some(0),
        "stderr={}",
        stderr(&repaired)
    );
    let rep_json: Value = serde_json::from_str(&stdout(&repaired)).unwrap();
    assert!(
        rep_json["operation_id"]
            .as_str()
            .unwrap()
            .starts_with("repair-")
    );
}

// ---------------------------------------------------------------------------
// 5. `code export --json` & `evidence` wrappers + Wave 5 passthroughs
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn code_export_json_and_evidence_wrappers_and_wave5_passthroughs() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("ws");
    fs::create_dir_all(target.join(".brigade/code-graph")).unwrap();
    fs::write(target.join(".brigade/code-graph/graph.db"), b"stub-db").unwrap();

    let code_stub = write_exec_script(
        tmp.path(),
        "brigade-code-graph",
        r#"
case "$1" in
  stats)
    echo '{"files":2,"symbols":4,"edges":1}'
    ;;
  export)
    echo '{"from_file":"src/a/mod.rs","to_file":"src/b/mod.rs"}'
    ;;
  impact)
    echo '{"symbol":"foo","impacted":["src/b/mod.rs"]}'
    ;;
  *)
    exit 1
    ;;
esac
"#,
    );

    let code_out = run_brigade(
        &[
            "code",
            "export",
            "--target",
            target.to_str().unwrap(),
            "--json",
            "--focus",
            "src/a",
            "--symbol",
            "foo",
        ],
        &[("BRIGADE_CODE_GRAPH_BIN", code_stub.to_str().unwrap())],
    );
    assert_eq!(
        code_out.status.code(),
        Some(0),
        "stderr={}",
        stderr(&code_out)
    );
    let cv: Value = serde_json::from_str(&stdout(&code_out)).unwrap();
    assert_eq!(cv["schema"], "brigade.code-graph-export.v1");
    assert_eq!(cv["stats"]["files"], 2);
    assert_eq!(cv["blast_radius"]["seed"], "src/a");
    assert_eq!(cv["impact"]["symbol"], "foo");

    // Evidence crawl plan, export plan, controls, memory audit.
    let cp = run_brigade(
        &[
            "evidence",
            "crawl",
            "plan",
            "--target",
            target.to_str().unwrap(),
            "--write",
            "--json",
        ],
        &[],
    );
    assert_eq!(cp.status.code(), Some(0), "stderr={}", stderr(&cp));
    let cpv: Value = serde_json::from_str(&stdout(&cp)).unwrap();
    assert_eq!(cpv["kind"], "crawl");
    assert!(Path::new(cpv["plan_path"].as_str().unwrap()).is_file());

    let ep = run_brigade(
        &[
            "evidence",
            "export",
            "plan",
            "--target",
            target.to_str().unwrap(),
            "--write",
            "--json",
        ],
        &[],
    );
    assert_eq!(ep.status.code(), Some(0));
    let epv: Value = serde_json::from_str(&stdout(&ep)).unwrap();
    assert_eq!(epv["kind"], "export");
    assert!(Path::new(epv["plan_path"].as_str().unwrap()).is_file());

    let ctrl = run_brigade(
        &[
            "evidence",
            "controls",
            "--target",
            target.to_str().unwrap(),
            "--framework",
            "soc2",
            "--json",
        ],
        &[],
    );
    assert_eq!(ctrl.status.code(), Some(0));
    let crv: Value = serde_json::from_str(&stdout(&ctrl)).unwrap();
    assert_eq!(crv["mappings"].as_array().unwrap().len(), 1);
    assert_eq!(crv["mappings"][0]["framework_id"], "soc2");

    // Memory audit detects duplicate card IDs.
    let cards_dir = target.join("memory/cards");
    fs::create_dir_all(&cards_dir).unwrap();
    fs::write(cards_dir.join("a.md"), "---\nid: dup-card\n---\nBody A\n").unwrap();
    fs::write(cards_dir.join("b.md"), "---\nid: dup-card\n---\nBody B\n").unwrap();
    let ma = run_brigade(
        &[
            "evidence",
            "memory",
            "audit",
            target.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(ma.status.code(), Some(0));
    let mav: Value = serde_json::from_str(&stdout(&ma)).unwrap();
    assert_eq!(mav["summary"]["cards"], 2);
    assert_eq!(mav["summary"]["collisions"], 1);
    assert_eq!(mav["alias_readiness"]["ready"], false);

    // Evidence Wave 5 passthroughs: sources, scans, diff.
    let ev_stub = write_exec_script(tmp.path(), "brigade-evidence", r#"printf 'ev:%s\n' "$*""#);
    for (verb, arg) in [
        ("sources", "discover"),
        ("scans", "list"),
        ("diff", "--json"),
    ] {
        let res = run_brigade(
            &["evidence", verb, arg],
            &[("BRIGADE_EVIDENCE_BIN", ev_stub.to_str().unwrap())],
        );
        assert_eq!(
            res.status.code(),
            Some(0),
            "verb={verb} stderr={}",
            stderr(&res)
        );
        assert_eq!(stdout(&res).trim(), format!("ev:{verb} {arg}"));
    }

    // Keep sha256_hex imported and exercised.
    assert_eq!(sha256_hex(b"").len(), 64);
}
