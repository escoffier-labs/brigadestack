//! Phase 1A end-to-end (library level): planner union, shadow escapes, and
//! the receipt index working together as the CLI composes them.

use brigade_verify_engine::planner::{Edge, OwnershipRule, PlanInput};
use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};
use brigade_verify_engine::{compare, plan};

fn sample_input() -> PlanInput {
    PlanInput {
        changed_files: vec!["src/brigade/foo.py".into(), "engines/hub/src/lib.rs".into()],
        dynamic_edges: vec![Edge {
            nodeid: "tests/test_foo.py::test_main".into(),
            touched: vec!["src/brigade/foo.py".into()],
            files: vec![],
        }],
        static_edges: vec![],
        static_affected_files: vec!["tests/test_bar.py".into()],
        static_file_level_fallbacks: vec![],
        static_affected_gaps: vec![],
        known_nodeids: vec![
            "tests/test_foo.py::test_main".into(),
            "tests/test_bar.py::test_static".into(),
            "tests/test_hub.py::test_hub".into(),
            "tests/test_new.py::test_unobserved".into(),
            "tests/test_unrelated.py::test_idle".into(),
        ],
        ownership: vec![OwnershipRule {
            prefix: "engines/".into(),
            nodeids: vec![],
            nodeid_prefixes: vec!["tests/test_hub.py".into()],
        }],
    }
}

#[test]
fn planner_unions_all_four_sources() {
    let p = plan(&sample_input());
    let ids: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert!(ids.contains(&"tests/test_foo.py::test_main"), "{ids:?}");
    assert!(ids.contains(&"tests/test_bar.py::test_static"), "{ids:?}");
    assert!(ids.contains(&"tests/test_hub.py::test_hub"), "{ids:?}");
    assert!(
        ids.contains(&"tests/test_new.py::test_unobserved"),
        "unobserved nodeids must always be selected: {ids:?}"
    );
    // test_idle is known and unobserved, so it is selected too (bias to
    // selecting); it must carry only the unobserved source.
    let idle = p
        .selected
        .iter()
        .find(|s| s.nodeid == "tests/test_unrelated.py::test_idle")
        .expect("unobserved idle nodeid selected");
    assert_eq!(
        idle.sources,
        vec![brigade_verify_engine::SelectionSource::Unobserved]
    );
    assert_eq!(p.source_counts.get("dynamic"), Some(&1));
    assert_eq!(p.source_counts.get("ownership"), Some(&1));
}

#[test]
fn shadow_report_flags_planner_escape_against_ground_truth() {
    let p = plan(&sample_input());
    let planned: Vec<String> = p.selected.iter().map(|s| s.nodeid.clone()).collect();
    // Ground truth: a full run failed test_main (planned) and a nodeid the
    // planner could not know about from these inputs.
    let report = compare(
        planned,
        ["tests/test_foo.py::test_main".to_string()],
        [
            "tests/test_foo.py::test_main".to_string(),
            "tests/test_unknown.py::test_surprise".to_string(),
        ],
    );
    assert_eq!(report.escapes, vec!["tests/test_unknown.py::test_surprise"]);
    assert_eq!(report.escape_rate, 0.5);
    assert_eq!(report.legacy_escape_rate, 0.5);
    assert_eq!(report.ground_truth_failed_count, 2);
}

#[test]
fn cli_rejects_a_malformed_code_graph_report() {
    let dir = tempfile::tempdir().unwrap();
    let bad = dir.path().join("affected.json");
    std::fs::write(&bad, r#"{"unexpected": true}"#).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["plan", "--changed", "src/foo.py", "--static-affected"])
        .arg(&bad)
        .output()
        .unwrap();
    assert!(!out.status.success(), "malformed report must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("affected_tests"), "{stderr}");
}

#[test]
fn cli_shadow_escape_exits_3_not_clap_usage_2() {
    let dir = tempfile::tempdir().unwrap();
    let legacy = dir.path().join("legacy.txt");
    let failed = dir.path().join("failed.txt");
    std::fs::write(&legacy, "tests/test_a.py::test_x\n").unwrap();
    std::fs::write(
        &failed,
        "tests/test_a.py::test_x\ntests/test_b.py::test_y\n",
    )
    .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["shadow", "--changed", "src/foo.py", "--legacy"])
        .arg(&legacy)
        .arg("--ground-truth")
        .arg(&failed)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tests/test_b.py::test_y"), "{stdout}");
}

#[test]
fn receipt_index_round_trips_a_plan_receipt() {
    let p = plan(&sample_input());
    let payload = serde_json::to_string(&p).unwrap();
    let idx = ReceiptIndex::open_in_memory().unwrap();
    idx.put(&Receipt {
        id: "plan-1".into(),
        head_sha: "deadbeef".into(),
        status: "planned".into(),
        created_at_unix: 42,
        payload_json: payload,
    })
    .unwrap();
    let stored = idx.get("plan-1").unwrap().unwrap();
    let reparsed: serde_json::Value = serde_json::from_str(&stored.payload_json).unwrap();
    assert_eq!(
        reparsed["selected"].as_array().unwrap().len(),
        p.selected.len()
    );
    assert_eq!(reparsed["source_counts"]["dynamic"], 1);
    assert_eq!(idx.list_by_head("deadbeef").unwrap().len(), 1);
    assert!(idx.list_by_head("other").unwrap().is_empty());
}

#[test]
fn planner_selects_exact_nodeids_with_static_edges_and_excludes_unrelated_siblings() {
    use brigade_verify_engine::planner::parse_code_graph_affected;

    let report_json = r#"{
        "affected_tests": [
            {"file_path": "tests/test_math.py"},
            {"file_path": "src/math_tests.blood"}
        ],
        "static_edges": [
            {
                "nodeid": "tests/test_math.py::test_add",
                "file_path": "tests/test_math.py",
                "files": ["src/math.py"],
                "symbols": ["add"],
                "min_hops": 1
            },
            {
                "nodeid": "src/math_tests.blood::probe.math_tests.adds numbers",
                "file_path": "src/math_tests.blood",
                "files": ["src/math.blood"],
                "symbols": ["probe.math.add"],
                "min_hops": 1
            }
        ],
        "file_level_fallbacks": [],
        "gaps": [],
        "truncated": false
    }"#;
    let parsed = parse_code_graph_affected(report_json, "affected.json").unwrap();
    assert!(parsed.gaps.is_empty());

    let p = plan(&PlanInput {
        changed_files: vec!["src/math.py".into(), "src/math.blood".into()],
        dynamic_edges: vec![],
        static_edges: parsed.static_edges,
        static_affected_files: parsed.affected_files,
        static_file_level_fallbacks: parsed.file_level_fallbacks,
        static_affected_gaps: parsed.gaps,
        known_nodeids: vec![
            "tests/test_math.py::test_add".into(),
            "tests/test_math.py::test_unrelated".into(),
            "src/math_tests.blood::probe.math_tests.adds numbers".into(),
            "src/math_tests.blood::probe.math_tests.unrelated".into(),
        ],
        ownership: vec![],
    });

    let ids: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "src/math_tests.blood::probe.math_tests.adds numbers",
            "tests/test_math.py::test_add",
        ],
        "unrelated siblings in exact-edge files must not be selected: {ids:?}"
    );
    assert!(p.gaps.is_empty(), "{p:?}");
}

#[test]
fn planner_falls_back_to_file_level_when_static_edges_absent_truncated_or_malformed() {
    use brigade_verify_engine::planner::parse_code_graph_affected;

    let known = vec![
        "tests/test_math.py::test_add".into(),
        "tests/test_math.py::test_unrelated".into(),
    ];

    // 1. Legacy report without static_edges -> file-level selection, no gap.
    let legacy = parse_code_graph_affected(
        r#"{"affected_tests": [{"file_path": "tests/test_math.py"}]}"#,
        "legacy.json",
    )
    .unwrap();
    let p_legacy = plan(&PlanInput {
        changed_files: vec!["src/math.py".into()],
        static_edges: legacy.static_edges,
        static_affected_files: legacy.affected_files,
        static_affected_gaps: legacy.gaps,
        known_nodeids: known.clone(),
        ..Default::default()
    });
    assert_eq!(p_legacy.selected.len(), 2);
    assert!(p_legacy.gaps.is_empty());

    // 2. Truncated report -> file-level fallback + gap, never silently dropped.
    let trunc = parse_code_graph_affected(
        r#"{
            "affected_tests": [{"file_path": "tests/test_math.py"}],
            "static_edges": [{"nodeid": "tests/test_math.py::test_add", "files": ["src/math.py"]}],
            "truncated": true
        }"#,
        "truncated.json",
    )
    .unwrap();
    assert!(trunc.static_edges.is_empty());
    let p_trunc = plan(&PlanInput {
        changed_files: vec!["src/math.py".into()],
        static_edges: trunc.static_edges,
        static_affected_files: trunc.affected_files,
        static_affected_gaps: trunc.gaps,
        known_nodeids: known.clone(),
        ..Default::default()
    });
    assert_eq!(p_trunc.selected.len(), 2);
    assert!(
        p_trunc
            .gaps
            .iter()
            .any(|g| g == "code_graph_affected_truncated"),
        "{p_trunc:?}"
    );

    // 3. Malformed static_edges -> file-level fallback + gap, never silently dropped.
    let malformed = parse_code_graph_affected(
        r#"{
            "affected_tests": [{"file_path": "tests/test_math.py"}],
            "static_edges": [{"nodeid": "", "files": ["src/math.py"]}]
        }"#,
        "malformed.json",
    )
    .unwrap();
    assert!(malformed.static_edges.is_empty());
    let p_malformed = plan(&PlanInput {
        changed_files: vec!["src/math.py".into()],
        static_edges: malformed.static_edges,
        static_affected_files: malformed.affected_files,
        static_affected_gaps: malformed.gaps,
        known_nodeids: known,
        ..Default::default()
    });
    assert_eq!(p_malformed.selected.len(), 2);
    assert!(
        p_malformed
            .gaps
            .iter()
            .any(|g| g == "malformed_code_graph_static_edges"),
        "{p_malformed:?}"
    );
}

#[test]
fn planner_unmapped_static_edge_fails_closed_to_file_level_with_gap() {
    let p = plan(&PlanInput {
        changed_files: vec!["src/math.py".into()],
        static_edges: vec![Edge::new(
            "tests/test_math.py::test_renamed",
            vec!["src/math.py".into()],
        )],
        static_affected_files: vec!["tests/test_math.py".into()],
        known_nodeids: vec![
            "tests/test_math.py::test_add".into(),
            "tests/test_math.py::test_sub".into(),
        ],
        ..Default::default()
    });

    let ids: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "tests/test_math.py::test_add",
            "tests/test_math.py::test_sub"
        ],
        "unmapped edge must fail closed to all known nodeids in the file: {ids:?}"
    );
    assert!(
        p.gaps
            .iter()
            .any(|g| g == "unmapped_static_edge_nodeid:tests/test_math.py::test_renamed"),
        "{p:?}"
    );
}

#[test]
fn planner_preserves_language_isolation_and_cli_consumes_per_nodeid_static_edges() {
    // Rust change selects only the exact Rust test nodeid and never Blood tests.
    let dir = tempfile::tempdir().unwrap();
    let affected = dir.path().join("affected.json");
    let known = dir.path().join("known.txt");
    let dyn_edges = dir.path().join("dynamic.json");

    std::fs::write(
        &affected,
        r#"{
            "affected_tests": [{"file_path": "tests/calc_test.rs"}],
            "static_edges": [
                {
                    "nodeid": "tests/calc_test.rs::test_add",
                    "file_path": "tests/calc_test.rs",
                    "files": ["src/calc.rs"],
                    "symbols": ["add"],
                    "min_hops": 1
                }
            ],
            "file_level_fallbacks": [],
            "gaps": [],
            "truncated": false
        }"#,
    )
    .unwrap();
    std::fs::write(
        &known,
        "tests/calc_test.rs::test_add\n\
         tests/calc_test.rs::test_unrelated\n\
         src/math_tests.blood::probe.math_tests.adds\n",
    )
    .unwrap();
    // Mark the Blood test as dynamically observed on its own Blood source file
    // so it is not selected as unobserved.
    std::fs::write(
        &dyn_edges,
        r#"[{"nodeid": "src/math_tests.blood::probe.math_tests.adds", "touched": ["src/math.blood"]}]"#,
    )
    .unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["plan", "--changed", "src/calc.rs", "--static-affected"])
        .arg(&affected)
        .arg("--known")
        .arg(&known)
        .arg("--dynamic")
        .arg(&dyn_edges)
        .args(["--canary-bps", "0"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cli plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let selected: Vec<&str> = parsed["selected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["nodeid"].as_str().unwrap())
        .collect();
    assert_eq!(selected, vec!["tests/calc_test.rs::test_add"]);
    assert!(parsed.get("gaps").is_none());
}

#[test]
fn standalone_static_edges_never_cancel_required_file_level_fallback() {
    use brigade_verify_engine::planner::parse_code_graph_affected;

    // Report requires file-level fallback for tests/test_math.py (truncated).
    let parsed = parse_code_graph_affected(
        r#"{
            "affected_tests": [{"file_path": "tests/test_math.py"}],
            "static_edges": [{"nodeid": "tests/test_math.py::test_add", "files": ["src/math.py"]}],
            "truncated": true
        }"#,
        "truncated.json",
    )
    .unwrap();
    assert_eq!(
        parsed.file_level_fallbacks,
        vec!["tests/test_math.py".to_string()]
    );

    // Caller also passes a standalone --static-edges entry for one test in the file.
    let mut static_edges = vec![Edge::new(
        "tests/test_math.py::test_add",
        vec!["src/math.py".into()],
    )];
    static_edges.extend(parsed.static_edges);

    let p = plan(&PlanInput {
        changed_files: vec!["src/math.py".into()],
        static_edges,
        static_affected_files: parsed.affected_files,
        static_file_level_fallbacks: parsed.file_level_fallbacks,
        static_affected_gaps: parsed.gaps,
        known_nodeids: vec![
            "tests/test_math.py::test_add".into(),
            "tests/test_math.py::test_sub".into(),
        ],
        ..Default::default()
    });
    let ids: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "tests/test_math.py::test_add",
            "tests/test_math.py::test_sub",
        ],
        "standalone static edge must not cancel file-level fallback: {ids:?}"
    );
}

#[test]
fn parse_code_graph_affected_records_gaps_on_malformed_fallbacks_and_gaps_arrays() {
    use brigade_verify_engine::planner::parse_code_graph_affected;

    let bad_fallbacks = parse_code_graph_affected(
        r#"{
            "affected_tests": [{"file_path": "tests/test_math.py"}],
            "static_edges": [{"nodeid": "tests/test_math.py::test_add", "files": ["src/math.py"]}],
            "file_level_fallbacks": [123]
        }"#,
        "bad_fallbacks.json",
    )
    .unwrap();
    assert!(bad_fallbacks.static_edges.is_empty());
    assert_eq!(
        bad_fallbacks.file_level_fallbacks,
        vec!["tests/test_math.py".to_string()]
    );
    assert!(
        bad_fallbacks
            .gaps
            .iter()
            .any(|g| g == "malformed_code_graph_file_level_fallbacks"),
        "{bad_fallbacks:?}"
    );

    let bad_gaps = parse_code_graph_affected(
        r#"{
            "affected_tests": [{"file_path": "tests/test_math.py"}],
            "static_edges": [{"nodeid": "tests/test_math.py::test_add", "files": ["src/math.py"]}],
            "gaps": ["existing_gap", 42]
        }"#,
        "bad_gaps.json",
    )
    .unwrap();
    assert!(bad_gaps.gaps.iter().any(|g| g == "existing_gap"));
    assert!(
        bad_gaps
            .gaps
            .iter()
            .any(|g| g == "malformed_code_graph_gaps"),
        "{bad_gaps:?}"
    );
}

#[test]
fn blood_cli_plan_honors_file_level_fallbacks_with_standalone_edges_and_isolates_gaps() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/math.blood"),
        "namespace probe.math\n\npub fn add(a: i64, b: i64) -> i64 { a + b }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/math_tests.blood"),
        "namespace probe.math_tests\n\n\
         test \"adds\" {\n    let x = probe.math.add(1, 2)\n}\n\n\
         test \"unrelated\" {\n    let y = 1\n}\n",
    )
    .unwrap();

    let affected = root.join("affected.json");
    let standalone = root.join("standalone.json");
    std::fs::write(
        &affected,
        r#"{
            "affected_tests": [
                {"file_path": "src/math_tests.blood"},
                {"file_path": "tests/widget.test.ts"}
            ],
            "static_edges": [],
            "file_level_fallbacks": ["src/math_tests.blood", "tests/widget.test.ts"],
            "gaps": [
                "exact_nodeids_unsupported:typescript:tests/widget.test.ts",
                "exact_nodeids_fallback:module_scope:tests/test_cfg.py",
                "exact_nodeids_fallback:unattributed_helper:src/math_tests.blood",
                "static_edges_truncated"
            ],
            "truncated": false
        }"#,
    )
    .unwrap();
    std::fs::write(
        &standalone,
        r#"[{"nodeid": "src/math_tests.blood::probe.math_tests.adds", "files": ["src/math.blood"]}]"#,
    )
    .unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["blood", "plan", "--root"])
        .arg(root)
        .args(["--changed", "src/math.blood", "--static-affected"])
        .arg(&affected)
        .arg("--static-edges")
        .arg(&standalone)
        .args(["--canary-bps", "0"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "blood plan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let selected: Vec<&str> = parsed["selected_nodeids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        selected,
        vec![
            "src/math_tests.blood::probe.math_tests.adds",
            "src/math_tests.blood::probe.math_tests.unrelated",
        ],
        "standalone --static-edges must not cancel Blood file_level_fallbacks: {selected:?}"
    );

    let report_gaps: Vec<&str> = parsed["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        report_gaps.contains(&"exact_nodeids_fallback:unattributed_helper:src/math_tests.blood"),
        "{report_gaps:?}"
    );
    assert!(
        report_gaps.contains(&"static_edges_truncated"),
        "{report_gaps:?}"
    );
    assert!(
        !report_gaps
            .iter()
            .any(|g| g.contains("widget.test.ts") || g.contains("test_cfg.py")),
        "non-Blood gaps must not leak into Blood plan report: {report_gaps:?}"
    );
}
