//! Integration tests for dead_code, cycles, affected, and edge confidence.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use brigade_code_graph::query::{affected, cycles, dead_code};
use brigade_code_graph::store::{init_schema, open_db, sync_repo};
use rusqlite::Connection;

/// lib.py defines helper (imported by app.py) plus two uncalled callables;
/// cycle_a.py and cycle_b.py call each other; tests/test_app.py calls run.
fn fixture() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root.join("lib.py"),
        "def helper():\n    return 1\n\ndef unused_fn():\n    return 2\n\ndef caller_local():\n    return helper()\n",
    );
    write(
        root.join("app.py"),
        "from lib import helper\n\ndef run():\n    return helper()\n",
    );
    write(
        root.join("cycle_a.py"),
        "from cycle_b import beta\n\ndef alpha():\n    return beta()\n",
    );
    write(
        root.join("cycle_b.py"),
        "from cycle_a import alpha\n\ndef beta():\n    return alpha()\n",
    );
    write(
        root.join("tests/test_app.py"),
        "from app import run\n\ndef test_run():\n    assert run()\n",
    );

    let conn = open_db(&root.join("g.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();
    (dir, conn)
}

/// Low-confidence candidates sort before the private function by file name,
/// so the report must use confidence rather than the SQL's file ordering.
fn dead_code_confidence_fixture() -> (tempfile::TempDir, Connection) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root.join("a_trait.rs"),
        "trait Handler {\n    fn handle(&self) {}\n}\n",
    );
    write(root.join("b_public.rs"), "pub fn exported_entry() {}\n");
    write(root.join("c_callback.rs"), "fn on_event() {}\n");
    write(
        root.join("d_export_list.js"),
        "function listedApi() {}\n\nexport { listedApi };\n",
    );
    write(
        root.join("z_private.rs"),
        "fn local_helper() {}\nfn pending_hint() {}\nfn import_hint() {}\n",
    );

    let conn = open_db(&root.join("g.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();
    (dir, conn)
}

fn write(path: impl AsRef<Path>, content: &str) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn dead_code_lists_uncalled_callables_only() {
    let (_dir, conn) = fixture();
    let report = dead_code(&conn, 100).unwrap();

    let names: Vec<&str> = report
        .symbols
        .iter()
        .map(|symbol| symbol.name.as_str())
        .collect();
    assert!(names.contains(&"unused_fn"), "names: {names:?}");
    assert!(names.contains(&"caller_local"), "names: {names:?}");
    // Called symbols, and symbols in test files, are not candidates.
    for called in ["helper", "run", "alpha", "beta", "test_run"] {
        assert!(!names.contains(&called), "{called} should not be listed");
    }
    assert_eq!(report.total, report.symbols.len());
    assert!(report.attribution.contains("not proof"));
}

#[test]
fn dead_code_limit_truncates_but_reports_total() {
    let (_dir, conn) = fixture();
    let report = dead_code(&conn, 1).unwrap();
    assert_eq!(report.symbols.len(), 1);
    assert_eq!(report.total, 2);
}

#[test]
fn dead_code_ranks_private_candidates_ahead_of_uncertain_ones() {
    let (_dir, conn) = dead_code_confidence_fixture();
    let report = dead_code(&conn, 100).unwrap();
    let by_name: HashMap<&str, _> = report
        .symbols
        .iter()
        .map(|symbol| (symbol.name.as_str(), symbol))
        .collect();

    let private = by_name.get("local_helper").expect("private candidate");
    assert_eq!(private.confidence, "high");
    assert!(
        private.reason.contains("private/local"),
        "{}",
        private.reason
    );

    for uncertain in ["handle", "exported_entry", "on_event", "listedApi"] {
        let symbol = by_name
            .get(uncertain)
            .expect("uncertain candidate retained");
        assert_eq!(symbol.confidence, "low", "{uncertain}: {symbol:?}");
        assert!(!symbol.reason.is_empty(), "{uncertain} needs a reason");
    }

    assert!(by_name["handle"].reason.contains("dynamic dispatch"));
    assert!(by_name["exported_entry"].reason.contains("public/exported"));
    assert!(by_name["on_event"].reason.contains("callback-style"));
    assert!(by_name["listedApi"].reason.contains("module visibility"));

    let private_position = report
        .symbols
        .iter()
        .position(|symbol| symbol.name == "local_helper")
        .unwrap();
    let first_uncertain_position = report
        .symbols
        .iter()
        .position(|symbol| {
            matches!(
                symbol.name.as_str(),
                "handle" | "exported_entry" | "on_event" | "listedApi"
            )
        })
        .unwrap();
    assert!(
        private_position < first_uncertain_position,
        "symbols: {:?}",
        report.symbols
    );

    let limited = dead_code(&conn, 1).unwrap();
    assert_eq!(limited.total, report.total);
    assert_eq!(limited.symbols[0].name, "local_helper");
    assert_eq!(limited.symbols[0].confidence, "high");

    let serialized = serde_json::to_value(&report).unwrap();
    for symbol in serialized["symbols"].as_array().unwrap() {
        assert!(matches!(
            symbol["confidence"].as_str(),
            Some("high" | "low")
        ));
        assert!(
            symbol["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty())
        );
    }
}

#[test]
fn dead_code_downgrades_stored_reference_hints() {
    let (_dir, conn) = dead_code_confidence_fixture();
    conn.execute(
        "INSERT INTO pending_calls(source_id, file_path, target_name, kind, qualifier, line)
         VALUES ('external-source', 'consumer.rs', 'pending_hint', 'bare', NULL, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO imports(file_path, module, local_name, imported_name, alias, line)
         VALUES ('consumer.rs', 'crate::z_private', 'renamed', 'import_hint', 'renamed', 1)",
        [],
    )
    .unwrap();

    let report = dead_code(&conn, 100).unwrap();
    let by_name: HashMap<&str, _> = report
        .symbols
        .iter()
        .map(|symbol| (symbol.name.as_str(), symbol))
        .collect();

    assert_eq!(by_name["pending_hint"].confidence, "low");
    assert!(by_name["pending_hint"].reason.contains("unresolved call"));
    assert_eq!(by_name["import_hint"].confidence, "low");
    assert!(by_name["import_hint"].reason.contains("import evidence"));
}

#[test]
fn cycles_reports_the_mutual_recursion_group() {
    let (_dir, conn) = fixture();
    let report = cycles(&conn).unwrap();

    assert_eq!(report.total_groups, 1, "groups: {:?}", report.groups);
    assert_eq!(
        report.groups[0],
        vec!["cycle_a.py".to_string(), "cycle_b.py".to_string()]
    );
    assert!(!report.truncated);
}

#[test]
fn affected_attributes_tests_through_call_edges() {
    let (_dir, conn) = fixture();
    let report = affected(&conn, &["lib.py".to_string()], 3).unwrap();

    assert_eq!(report.changed_files, vec!["lib.py".to_string()]);
    assert!(report.missing_files.is_empty());
    assert_eq!(report.affected_tests.len(), 1, "{report:?}");
    let test = &report.affected_tests[0];
    assert_eq!(test.file_path, "tests/test_app.py");
    assert_eq!(test.min_hops, 2);
    assert_eq!(test.via, vec!["test_run".to_string()]);

    // app.py reaches lib.py at one hop; lib.py itself is input, not a finding.
    let impacted: Vec<&str> = report
        .impacted_files
        .iter()
        .map(|row| row.file_path.as_str())
        .collect();
    assert_eq!(impacted, vec!["app.py"]);
    assert!(report.attribution.contains("lower bound"));
}

#[test]
fn affected_depth_one_stops_before_the_test() {
    let (_dir, conn) = fixture();
    let report = affected(&conn, &["lib.py".to_string()], 1).unwrap();
    assert!(report.affected_tests.is_empty(), "{report:?}");
    assert_eq!(report.impacted_files.len(), 1);
}

#[test]
fn affected_reports_unknown_inputs_as_missing() {
    let (_dir, conn) = fixture();
    let report = affected(&conn, &["nope.py".to_string()], 3).unwrap();
    assert_eq!(report.missing_files, vec!["nope.py".to_string()]);
    assert!(report.changed_files.is_empty());
    assert!(report.affected_tests.is_empty());
}

#[test]
fn edge_confidence_reflects_the_resolution_path() {
    let (_dir, conn) = fixture();
    let confidence = |source: &str, target: &str| -> f64 {
        conn.query_row(
            "SELECT e.confidence FROM edges e
             JOIN symbols src ON src.id = e.source
             JOIN symbols dst ON dst.id = e.target
             WHERE src.name = ?1 AND dst.name = ?2",
            [source, target],
            |row| row.get(0),
        )
        .unwrap()
    };

    // Import-strict resolutions score highest; same-file bare calls lower.
    assert_eq!(confidence("run", "helper"), 0.9);
    assert_eq!(confidence("test_run", "run"), 0.9);
    assert_eq!(confidence("caller_local", "helper"), 0.8);
}

#[test]
fn affected_emits_per_nodeid_static_edges_for_python_and_preserves_json_compat() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("src/math.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_math.py"),
        "from src.math import add\n\n\
         def test_add():\n    assert add(1, 2) == 3\n\n\
         class TestSuite:\n    def test_add_method(self):\n        assert add(2, 3) == 5\n\n\
         def test_unrelated():\n    assert 1 == 1\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/math.py".to_string()], 3).unwrap();
    assert_eq!(report.affected_tests.len(), 1);
    assert_eq!(report.affected_tests[0].file_path, "tests/test_math.py");
    assert!(report.file_level_fallbacks.is_empty(), "{report:?}");
    assert!(report.gaps.is_empty(), "{report:?}");

    let nodeids: Vec<&str> = report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        nodeids,
        vec![
            "tests/test_math.py::TestSuite::test_add_method",
            "tests/test_math.py::test_add",
        ],
        "unrelated sibling test must not be emitted: {report:?}"
    );
    for edge in &report.static_edges {
        assert_eq!(edge.file_path, "tests/test_math.py");
        assert_eq!(edge.files, vec!["src/math.py".to_string()]);
        assert_eq!(edge.symbols, vec!["add".to_string()]);
        assert_eq!(edge.min_hops, 1);
    }

    // Additive JSON backward-compatibility check: old fields remain intact.
    let json: serde_json::Value = serde_json::to_value(&report).unwrap();
    assert!(json["attribution"].is_string());
    assert_eq!(json["depth"], 3);
    assert_eq!(json["changed_files"], serde_json::json!(["src/math.py"]));
    assert_eq!(json["missing_files"], serde_json::json!([]));
    assert_eq!(json["truncated"], serde_json::json!(false));
    assert_eq!(
        json["affected_tests"][0]["file_path"],
        serde_json::json!("tests/test_math.py")
    );
    assert_eq!(json["affected_tests"][0]["min_hops"], serde_json::json!(1));
    assert!(json["affected_tests"][0]["via"].is_array());
    assert_eq!(json["static_edges"].as_array().unwrap().len(), 2);
}

#[test]
fn affected_emits_per_nodeid_static_edges_for_rust_and_blood_excluding_unrelated_siblings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    // Rust fixture
    std::fs::write(
        root.join("src/calc.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/calc_test.rs"),
        "use crate::calc::add;\n\n\
         #[test]\nfn test_add() { let sum = add(1, 2); assert_eq!(sum, 3); }\n\n\
         #[test]\nfn test_unrelated() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    // Blood fixture
    std::fs::write(
        root.join("src/math.blood"),
        "namespace probe.math\n\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/math_tests.blood"),
        "namespace probe.math_tests\n\n\
         test \"adds numbers\" {\n    let x = probe.math.add(1, 2)\n}\n\n\
         test \"unrelated check\" {\n    let y = 1\n}\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let rust_report = affected(&conn, &["src/calc.rs".to_string()], 3).unwrap();
    assert_eq!(rust_report.affected_tests.len(), 1);
    assert_eq!(
        rust_report.affected_tests[0].file_path,
        "tests/calc_test.rs"
    );
    let rust_nodeids: Vec<&str> = rust_report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(rust_nodeids, vec!["tests/calc_test.rs::test_add"]);
    assert!(
        rust_report.file_level_fallbacks.is_empty(),
        "{rust_report:?}"
    );
    assert!(rust_report.gaps.is_empty(), "{rust_report:?}");

    let blood_report = affected(&conn, &["src/math.blood".to_string()], 3).unwrap();
    assert_eq!(blood_report.affected_tests.len(), 1);
    assert_eq!(
        blood_report.affected_tests[0].file_path,
        "src/math_tests.blood"
    );
    let blood_nodeids: Vec<&str> = blood_report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        blood_nodeids,
        vec!["src/math_tests.blood::probe.math_tests.adds numbers"]
    );
    assert_eq!(
        blood_report.static_edges[0].files,
        vec!["src/math.blood".to_string()]
    );
    assert!(
        blood_report.file_level_fallbacks.is_empty(),
        "{blood_report:?}"
    );
    assert!(blood_report.gaps.is_empty(), "{blood_report:?}");
}

#[test]
fn affected_emits_file_level_fallback_and_gap_for_unsupported_language_and_module_scope() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    // TypeScript test file (unsupported for exact per-nodeid edges).
    std::fs::write(
        root.join("src/widget.ts"),
        "export function render(): string { return 'ok'; }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/widget.test.ts"),
        "import { render } from '../src/widget';\n\
         export function runCase() { return render(); }\n",
    )
    .unwrap();

    // Python test file with module-scope call (must fall back to file level).
    std::fs::write(root.join("src/cfg.py"), "def load():\n    return 1\n").unwrap();
    std::fs::write(
        root.join("tests/test_cfg.py"),
        "from src.cfg import load\n\
         DEFAULT = load()\n\n\
         def test_a():\n    assert DEFAULT == 1\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let ts_report = affected(&conn, &["src/widget.ts".to_string()], 3).unwrap();
    assert_eq!(ts_report.affected_tests.len(), 1);
    assert_eq!(
        ts_report.affected_tests[0].file_path,
        "tests/widget.test.ts"
    );
    assert!(ts_report.static_edges.is_empty(), "{ts_report:?}");
    assert_eq!(
        ts_report.file_level_fallbacks,
        vec!["tests/widget.test.ts".to_string()]
    );
    assert!(
        ts_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_unsupported:typescript:tests/widget.test.ts"),
        "{ts_report:?}"
    );

    let py_report = affected(&conn, &["src/cfg.py".to_string()], 3).unwrap();
    assert_eq!(py_report.affected_tests.len(), 1);
    assert_eq!(py_report.affected_tests[0].file_path, "tests/test_cfg.py");
    assert!(py_report.static_edges.is_empty(), "{py_report:?}");
    assert_eq!(
        py_report.file_level_fallbacks,
        vec!["tests/test_cfg.py".to_string()]
    );
    assert!(
        py_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:module_scope:tests/test_cfg.py"),
        "{py_report:?}"
    );
}

#[test]
fn affected_falls_back_to_file_level_for_inherited_python_test_class() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("src/math.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_inherited.py"),
        "from src.math import add\n\n\
         class BaseTest:\n    def test_add(self):\n        assert add(1, 2) == 3\n\n\
         class SubTest(BaseTest):\n    pass\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/math.py".to_string()], 3).unwrap();
    assert_eq!(report.affected_tests.len(), 1);
    assert!(report.static_edges.is_empty(), "{report:?}");
    assert_eq!(
        report.file_level_fallbacks,
        vec!["tests/test_inherited.py".to_string()]
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:inherited_test_class:tests/test_inherited.py"),
        "{report:?}"
    );
}

#[test]
fn affected_excludes_go_test_main_and_rust_test_helpers_from_exact_edges() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    // Go TestMain harness must fall back to file level, not emit TestMain as a runnable test.
    std::fs::write(
        root.join("pkg/setup.go"),
        "package pkg\n\nfunc InitEnv() {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("pkg/setup_test.go"),
        "package pkg\n\nimport \"testing\"\n\n\
         func TestMain(m *testing.M) { InitEnv() }\n\n\
         func TestSomething(t *testing.T) {}\n",
    )
    .unwrap();

    // Rust helper named `test_helper` called by `real_test` must not be emitted as a test nodeid.
    std::fs::write(
        root.join("src/calc.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/helper_test.rs"),
        "use crate::calc::add;\n\n\
         fn test_helper() -> i32 { add(1, 2) }\n\n\
         #[test]\nfn real_test() { let got = test_helper(); assert_eq!(got, 3); }\n\n\
         #[test]\nfn unrelated_test() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let go_report = affected(&conn, &["pkg/setup.go".to_string()], 3).unwrap();
    assert_eq!(go_report.affected_tests.len(), 1);
    assert!(go_report.static_edges.is_empty(), "{go_report:?}");
    assert_eq!(
        go_report.file_level_fallbacks,
        vec!["pkg/setup_test.go".to_string()]
    );
    assert!(
        go_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:no_test_symbols:pkg/setup_test.go"),
        "{go_report:?}"
    );

    let rust_report = affected(&conn, &["src/calc.rs".to_string()], 3).unwrap();
    let rust_nodeids: Vec<&str> = rust_report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(rust_nodeids, vec!["tests/helper_test.rs::real_test"]);
    assert!(
        rust_report.file_level_fallbacks.is_empty(),
        "{rust_report:?}"
    );
}

#[test]
fn affected_multi_path_dag_symbols_are_complete_and_deterministic() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("src/core.py"),
        "def sym_a():\n    return 1\n\ndef sym_b():\n    return 2\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/mid.py"),
        "from src.core import sym_a\n\ndef mid():\n    return sym_a()\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/entry.py"),
        "from src.core import sym_b\nfrom src.mid import mid\n\n\
         def entry():\n    return sym_b() + mid()\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_dag.py"),
        "from src.entry import entry\n\ndef test_x():\n    assert entry() == 3\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/core.py".to_string()], 3).unwrap();
    assert_eq!(report.static_edges.len(), 1, "{report:?}");
    let edge = &report.static_edges[0];
    assert_eq!(edge.nodeid, "tests/test_dag.py::test_x");
    assert_eq!(edge.min_hops, 2);
    assert_eq!(
        edge.symbols,
        vec!["sym_a".to_string(), "sym_b".to_string()],
        "both short-path and longer-within-depth symbols must be collected: {edge:?}"
    );
}

#[test]
fn affected_falls_back_to_file_level_for_multiline_python_subclass() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("src/math.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_multiline.py"),
        "from src.math import add\n\n\
         class BaseTest:\n    def test_add(self):\n        assert add(1, 2) == 3\n\n\
         class SubTest(\n    BaseTest,\n):\n    pass\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/math.py".to_string()], 3).unwrap();
    assert_eq!(report.affected_tests.len(), 1);
    assert!(report.static_edges.is_empty(), "{report:?}");
    assert_eq!(
        report.file_level_fallbacks,
        vec!["tests/test_multiline.py".to_string()]
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:inherited_test_class:tests/test_multiline.py"),
        "{report:?}"
    );
}

#[test]
fn affected_emits_go_exact_nodeid_and_handles_unattributed_helper_and_astro_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("pkg")).unwrap();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    // Go happy-path exact nodeid.
    std::fs::write(
        root.join("pkg/calc.go"),
        "package pkg\n\nfunc Add(a, b int) int { return a + b }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("pkg/calc_test.go"),
        "package pkg\n\nimport \"testing\"\n\n\
         func TestAdd(t *testing.T) { _ = Add(1, 2) }\n\n\
         func TestOther(t *testing.T) {}\n",
    )
    .unwrap();

    // Python unattributed helper: test_direct reaches add at hop 1, helper reaches
    // add at hop 1, but test_indirect calls helper (hop 2, beyond depth=1).
    std::fs::write(
        root.join("src/math.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/test_helper_gap.py"),
        "from src.math import add\n\n\
         def helper():\n    return add(1, 2)\n\n\
         def test_direct():\n    assert add(1, 2) == 3\n\n\
         def test_indirect():\n    assert helper() == 3\n",
    )
    .unwrap();

    // Astro file under tests/ (unsupported for exact nodeids).
    std::fs::write(
        root.join("src/util.ts"),
        "export function fmt(): string { return 'ok'; }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/Card.astro"),
        "---\nimport { fmt } from '../src/util';\nfunction renderCard() { return fmt(); }\n---\n<div>{renderCard()}</div>\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let go_report = affected(&conn, &["pkg/calc.go".to_string()], 3).unwrap();
    let go_nodeids: Vec<&str> = go_report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(go_nodeids, vec!["pkg/calc_test.go::TestAdd"]);
    assert!(go_report.file_level_fallbacks.is_empty(), "{go_report:?}");
    assert!(go_report.gaps.is_empty(), "{go_report:?}");

    let helper_report = affected(&conn, &["src/math.py".to_string()], 1).unwrap();
    assert!(helper_report.static_edges.is_empty(), "{helper_report:?}");
    assert_eq!(
        helper_report.file_level_fallbacks,
        vec!["tests/test_helper_gap.py".to_string()]
    );
    assert!(
        helper_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:unattributed_helper:tests/test_helper_gap.py"),
        "{helper_report:?}"
    );

    let astro_report = affected(&conn, &["src/util.ts".to_string()], 3).unwrap();
    assert!(astro_report.static_edges.is_empty(), "{astro_report:?}");
    assert_eq!(
        astro_report.file_level_fallbacks,
        vec!["tests/Card.astro".to_string()]
    );
    assert!(
        astro_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_unsupported:astro:tests/Card.astro"),
        "{astro_report:?}"
    );
}

#[test]
fn affected_rust_test_attributes_classify_async_nested_called_and_uncalled_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/calc.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n\
         pub fn sub(a: i32, b: i32) -> i32 { a - b }\n",
    )
    .unwrap();

    // Rust test file with #[tokio::test], nested mod #[test], and a #[test] called by another #[test].
    std::fs::write(
        root.join("tests/attr_test.rs"),
        "use crate::calc::add;\n\n\
         #[tokio::test]\nasync fn test_async_add() { let _ = add(1, 2); }\n\n\
         #[test]\nfn test_called() { let _ = add(2, 3); }\n\n\
         #[test]\nfn test_caller() { test_called(); }\n\n\
         mod nested {\n\
             use crate::calc::add;\n\
             #[test]\n\
             fn test_inner() { let _ = add(3, 4); }\n\
         }\n\n\
         #[test]\nfn test_unrelated() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    // Rust test file where only an uncalled non-test function (e.g. Drop/main/helper) reaches `sub`.
    std::fs::write(
        root.join("tests/uncalled_helper_test.rs"),
        "use crate::calc::sub;\n\n\
         #[cfg(test)]\nfn uncalled_helper() -> i32 { sub(5, 2) }\n\n\
         #[test]\nfn test_other() { assert_eq!(1, 1); }\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let add_report = affected(&conn, &["src/calc.rs".to_string()], 3).unwrap();
    let add_nodeids: Vec<&str> = add_report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        add_nodeids,
        vec![
            "tests/attr_test.rs::nested::test_inner",
            "tests/attr_test.rs::test_async_add",
            "tests/attr_test.rs::test_called",
            "tests/attr_test.rs::test_caller",
        ],
        "attr_test.rs should emit exact nodeids including tokio::test, nested mod, and called #[test]: {add_report:?}"
    );
    // uncalled_helper_test.rs must NOT emit `uncalled_helper` as a fake test nodeid; it must fail closed.
    assert_eq!(
        add_report.file_level_fallbacks,
        vec!["tests/uncalled_helper_test.rs".to_string()],
        "{add_report:?}"
    );
    assert!(
        add_report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_fallback:no_test_symbols:tests/uncalled_helper_test.rs"),
        "{add_report:?}"
    );
}

#[test]
fn affected_ts_js_emits_static_test_callback_edges_and_fails_closed_for_dynamic_cases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/math.ts"),
        "export function add(a: number, b: number): number { return a + b; }\n\
         export function mul(a: number, b: number): number { return a * b; }\n",
    )
    .unwrap();

    // Statically resolvable TS test file (top-level test + nested describe/it + local helper).
    std::fs::write(
        root.join("tests/math.test.ts"),
        "import { add } from '../src/math';\n\n\
         function helper() { return add(1, 2); }\n\n\
         test('direct add', () => { add(1, 2); });\n\n\
         describe('Suite', () => {\n\
           it('via helper', () => { helper(); });\n\
           it('unrelated', () => { const x = 1; });\n\
         });\n",
    )
    .unwrap();

    // Dynamic TS test file (dynamic title + beforeEach) must fail closed.
    std::fs::write(
        root.join("tests/dynamic.test.ts"),
        "import { mul } from '../src/math';\n\n\
         const label = 'case';\n\
         test(label, () => { mul(2, 3); });\n",
    )
    .unwrap();

    // Suite hook (beforeEach) in TS must fail closed.
    std::fs::write(
        root.join("tests/hook.spec.js"),
        "import { mul } from '../src/math';\n\n\
         describe('Hooks', () => {\n\
           beforeEach(() => { mul(2, 3); });\n\
           test('runs', () => {});\n\
         });\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/math.ts".to_string()], 3).unwrap();
    let nodeids: Vec<&str> = report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        nodeids,
        vec![
            "tests/math.test.ts::direct add",
            "tests/math.test.ts::Suite.via helper",
        ],
        "static TS tests should emit exact nodeids without unrelated siblings: {report:?}"
    );
    assert_eq!(
        report.file_level_fallbacks,
        vec![
            "tests/dynamic.test.ts".to_string(),
            "tests/hook.spec.js".to_string(),
        ],
        "{report:?}"
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_unsupported:typescript:tests/dynamic.test.ts"),
        "{report:?}"
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_unsupported:typescript:tests/hook.spec.js"),
        "{report:?}"
    );
}

#[test]
fn affected_traces_ts_test_through_astro_component_frontmatter_calls() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src/lib")).unwrap();
    std::fs::create_dir_all(root.join("src/components")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/lib/title.ts"),
        "export function formatTitle(raw: string): string { return raw.toUpperCase(); }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("src/components/Card.astro"),
        "---\n\
         import { formatTitle } from '../lib/title';\n\
         const heading = formatTitle('card');\n\
         ---\n\
         <h1>{heading}</h1>\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/card.test.ts"),
        "import Card from '../src/components/Card.astro';\n\n\
         test('renders card', () => {\n\
           Card();\n\
         });\n\n\
         test('renders via container', async () => {\n\
           await container.renderToString(Card);\n\
         });\n\n\
         test('unrelated', () => {\n\
           const n = 1;\n\
         });\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/lib/title.ts".to_string()], 3).unwrap();
    assert!(
        report
            .impacted_files
            .iter()
            .any(|f| f.file_path == "src/components/Card.astro"),
        "Card.astro should be impacted through frontmatter call: {report:?}"
    );
    let nodeids: Vec<&str> = report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        nodeids,
        vec![
            "tests/card.test.ts::renders card",
            "tests/card.test.ts::renders via container",
        ]
    );
    assert!(report.file_level_fallbacks.is_empty(), "{report:?}");
    assert!(report.gaps.is_empty(), "{report:?}");
}

#[test]
fn affected_ts_named_hook_callback_fails_closed_even_when_one_test_calls_helper() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/setup.ts"),
        "export function setup(): void {}\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/named_hook.test.ts"),
        "import { setup } from '../src/setup';\n\n\
         beforeEach(setup);\n\n\
         test('explicitly calls setup', () => {\n\
           setup();\n\
         });\n\n\
         test('relies on beforeEach', () => {\n\
           const n = 1;\n\
         });\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/setup.ts".to_string()], 3).unwrap();
    assert!(
        report.static_edges.is_empty(),
        "named hook callback should fail closed instead of emitting partial test nodeids: {report:?}"
    );
    assert_eq!(
        report.file_level_fallbacks,
        vec!["tests/named_hook.test.ts".to_string()],
        "{report:?}"
    );
    assert!(
        report
            .gaps
            .iter()
            .any(|g| g == "exact_nodeids_unsupported:typescript:tests/named_hook.test.ts"),
        "{report:?}"
    );
}

#[test]
fn affected_ts_test_title_matching_helper_name_does_not_become_false_callee() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/dep.ts"),
        "export function dep(): number { return 1; }\n",
    )
    .unwrap();
    std::fs::write(
        root.join("tests/title_collision.test.ts"),
        "import { dep } from '../src/dep';\n\n\
         function helper(): number {\n\
           return 42;\n\
         }\n\n\
         test('helper', () => {\n\
           dep();\n\
         });\n\n\
         test('unrelated calls helper', () => {\n\
           helper();\n\
         });\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/dep.ts".to_string()], 3).unwrap();
    let nodeids: Vec<&str> = report
        .static_edges
        .iter()
        .map(|e| e.nodeid.as_str())
        .collect();
    assert_eq!(
        nodeids,
        vec!["tests/title_collision.test.ts::helper"],
        "calling helper() must not resolve to test('helper'): {report:?}"
    );
    assert!(report.file_level_fallbacks.is_empty(), "{report:?}");
    assert!(report.gaps.is_empty(), "{report:?}");
}

#[test]
fn affected_ts_escaped_titles_comments_and_non_inline_callback_variants_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::create_dir_all(root.join("tests")).unwrap();

    std::fs::write(
        root.join("src/shared.ts"),
        "export function runShared(): void {}\n",
    )
    .unwrap();
    // 1. Escaped title must fail closed rather than emitting truncated nodeid.
    std::fs::write(
        root.join("tests/escaped.test.ts"),
        "import { runShared } from '../src/shared';\n\n\
         test('doesn\\'t throw', () => {\n\
           runShared();\n\
         });\n",
    )
    .unwrap();
    // 2. Comment before imported hook callback must not drop edge.
    std::fs::write(
        root.join("tests/comment_hook.test.ts"),
        "import { runShared } from '../src/shared';\n\n\
         beforeEach(/* reason */ runShared);\n\
         test('a', () => {});\n",
    )
    .unwrap();
    // 3. 3-arg timeout call with imported callback reference.
    std::fs::write(
        root.join("tests/timeout_ref.test.ts"),
        "import { runShared } from '../src/shared';\n\n\
         test('shared', runShared, 5000);\n",
    )
    .unwrap();
    // 4. test.each with imported callback reference.
    std::fs::write(
        root.join("tests/each_ref.test.ts"),
        "import { runShared } from '../src/shared';\n\n\
         test.each([1, 2])('case %i', runShared);\n",
    )
    .unwrap();
    // 5. Chained modifier with imported callback reference.
    std::fs::write(
        root.join("tests/chained_ref.test.ts"),
        "import { runShared } from '../src/shared';\n\n\
         test.only.concurrent('chained', runShared);\n",
    )
    .unwrap();

    let conn = open_db(&root.join("graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let report = affected(&conn, &["src/shared.ts".to_string()], 3).unwrap();
    assert!(
        report.static_edges.is_empty(),
        "fail-closed TS variants must not emit partial or truncated static edges: {report:?}"
    );
    assert_eq!(
        report.file_level_fallbacks,
        vec![
            "tests/chained_ref.test.ts".to_string(),
            "tests/comment_hook.test.ts".to_string(),
            "tests/each_ref.test.ts".to_string(),
            "tests/escaped.test.ts".to_string(),
            "tests/timeout_ref.test.ts".to_string(),
        ],
        "{report:?}"
    );
    for file in &report.file_level_fallbacks {
        assert!(
            report
                .gaps
                .iter()
                .any(|g| g == &format!("exact_nodeids_unsupported:typescript:{file}")),
            "missing fail-closed gap for {file}: {report:?}"
        );
    }
}
