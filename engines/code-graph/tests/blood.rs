//! Blood package indexing, cross-file resolution, query, and doctor coverage.

use std::fs;
use std::path::Path;

use brigade_code_graph::extractors::blood::extract_blood;
use brigade_code_graph::model::{CallKind, Direction};
use brigade_code_graph::query::{
    affected, dead_code, doctor, graph_edges, impact_edges, outline, search_symbols, stats,
};
use brigade_code_graph::store::{explain_calls, init_schema, open_db, sync_repo};

fn write(path: impl AsRef<Path>, content: &str) {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn blood_workspace() -> (tempfile::TempDir, rusqlite::Connection) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write(
        root.join("package.blood"),
        r#"Package {
    name: "shop-demo"
    src: "src"
    entry: "shop.app.main"
    deps: [
        Dep { name: "http", caps: [.Net] }
    ]
}
"#,
    );

    write(
        root.join("src/cart.blood"),
        r#"namespace shop.cart

@derive(Copy, Eq)
pub struct Line {
    sku: str
    qty: u64 = 1
}

linear struct Receipt {
    total: u64
}

pub enum Status {
    Open
    Paid { at: u64 }
}

pub const MAX_LINES: u64 = 100

pub fn add(a: u64, b: u64) -> u64 {
    a + b
}

pub fn Line.total(l: Line) -> u64 {
    add(l.qty, 1)
}
"#,
    );

    write(
        root.join("src/greeter.blood"),
        r#"namespace shop.greeter

pub service Greeter default Greeter.Plain {
    fn greet(name: str) -> str;
}

pub layer Greeter.Plain: Greeter {
    fn greet(name: str) -> str {
        format_name(name)
    }
}

pub bundle Quiet = { Greeter.Plain }

priv fn format_name(name: str) -> str {
    "hi $name"
}
"#,
    );

    write(
        root.join("src/app.blood"),
        r#"namespace shop.app

pub fn summarize(item: shop.cart.Line, xs: Vec<u64>) -> str {
    let kept = xs.filter { x => x > 0 }
    let amount = shop.cart.add(
        shop.cart.Line.total(item),
        kept.len(),
    )
    let greeting = shop.greeter.Greeter.greet("buyer")
    let now = std.sys.Clock.now()
    "$greeting: ${amount} at $now"
}

pub fn main() -> u8 {
    let item = shop.cart.Line { sku: "book", qty: 2 }
    let _ = summarize(item, [])
    0
}
"#,
    );

    write(
        root.join("src/cart_tests.blood"),
        r#"namespace shop.cart

test "line total calls add" {
    let item = Line { sku: "pen", qty: 4 }
    assert Line.total(item) == 5
}
"#,
    );

    // Sibling Rust file with a same-named `add` to verify language-family isolation.
    write(
        root.join("native/math.rs"),
        r#"pub fn add(a: u64, b: u64) -> u64 {
    a + b
}
"#,
    );

    let conn = open_db(&root.join("code-graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();
    (dir, conn)
}

#[test]
fn blood_files_are_indexed_searched_outlined_and_reported_in_stats_and_doctor() {
    let (dir, conn) = blood_workspace();

    let report = stats(&conn).unwrap();
    assert_eq!(report.language_files.get("blood").copied(), Some(5));
    assert_eq!(report.language_files.get("rust").copied(), Some(1));
    assert!(report.imports >= 1, "expected package.blood dep import");

    let hits = search_symbols(&conn, "Greeter", 20).unwrap();
    assert!(
        hits.iter()
            .any(|h| h.qualified_name == "shop.greeter.Greeter"),
        "expected Greeter service in search hits: {hits:?}"
    );

    let cart_outline = outline(&conn, "src/cart.blood").unwrap();
    let kinds_and_names: Vec<(&str, &str)> = cart_outline
        .iter()
        .map(|row| (row.symbol.kind.as_str(), row.symbol.qualified_name.as_str()))
        .collect();
    assert!(kinds_and_names.contains(&("struct", "shop.cart.Line")));
    assert!(kinds_and_names.contains(&("struct", "shop.cart.Receipt")));
    assert!(kinds_and_names.contains(&("enum", "shop.cart.Status")));
    assert!(kinds_and_names.contains(&("const", "shop.cart.MAX_LINES")));
    assert!(kinds_and_names.contains(&("function", "shop.cart.add")));
    assert!(kinds_and_names.contains(&("method", "shop.cart.Line.total")));

    let doc = doctor(&conn, dir.path(), &dir.path().join("code-graph.db")).unwrap();
    assert_eq!(doc.verdict, "FRESH");
    assert_eq!(doc.parse_errors.count, 0);
    let cov = doc
        .coverage
        .get("blood")
        .expect("blood language coverage in doctor");
    assert_eq!(cov.files, 5);
    assert!(cov.symbols >= 12);
    assert!(cov.resolved_call_sites >= 5);
    assert!(cov.cross_file_edges >= 4);
}

#[test]
fn blood_cross_file_calls_resolve_and_never_cross_language_families() {
    let (_dir, conn) = blood_workspace();

    // `shop.app.summarize` -> `shop.cart.add` (cross-file namespace-qualified call)
    let add_callers = graph_edges(&conn, "shop.cart.add", Direction::Incoming).unwrap();
    assert!(
        add_callers
            .iter()
            .any(|e| e.source_file == "src/app.blood" && e.source == "shop.app.summarize"),
        "expected summarize -> shop.cart.add edge: {add_callers:?}"
    );

    // `shop.app.summarize` -> `shop.cart.Line.total`
    let total_callers = graph_edges(&conn, "shop.cart.Line.total", Direction::Incoming).unwrap();
    assert!(
        total_callers
            .iter()
            .any(|e| e.source_file == "src/app.blood"),
        "expected app -> Line.total edge: {total_callers:?}"
    );
    assert!(
        total_callers
            .iter()
            .any(|e| e.source_file == "src/cart_tests.blood"),
        "expected cart_tests -> Line.total edge: {total_callers:?}"
    );

    // `shop.app.summarize` -> `shop.greeter.Greeter.greet`
    let greet_callers =
        graph_edges(&conn, "shop.greeter.Greeter.greet", Direction::Incoming).unwrap();
    assert!(
        greet_callers
            .iter()
            .any(|e| e.source_file == "src/app.blood"),
        "expected app -> Greeter.greet edge: {greet_callers:?}"
    );

    // `package.blood` entry -> `shop.app.main`
    let main_callers = graph_edges(&conn, "shop.app.main", Direction::Incoming).unwrap();
    assert!(
        main_callers
            .iter()
            .any(|e| e.source_file == "package.blood"),
        "expected package.blood -> shop.app.main edge: {main_callers:?}"
    );

    // Rust `native/math.rs::add` must have zero callers from Blood.
    let rust_add_callers = graph_edges(&conn, "native/math.rs::add", Direction::Incoming).unwrap();
    assert!(
        rust_add_callers.is_empty(),
        "Blood call must not resolve across language families into Rust: {rust_add_callers:?}"
    );

    // Unresolved stdlib call `std.sys.Clock.now()` must not fabricate an edge.
    let summarize_callees = graph_edges(&conn, "shop.app.summarize", Direction::Outgoing).unwrap();
    assert!(
        summarize_callees.iter().all(|e| e.target != "now"),
        "stdlib call should remain unresolved: {summarize_callees:?}"
    );
}

#[test]
fn blood_affected_and_impact_attribute_blood_tests_and_downstream_files() {
    let (_dir, conn) = blood_workspace();

    let report = affected(&conn, &["src/cart.blood".to_string()], 3).unwrap();
    assert!(report.missing_files.is_empty());
    assert!(
        report
            .affected_tests
            .iter()
            .any(|f| f.file_path == "src/cart_tests.blood"),
        "expected src/cart_tests.blood in affected_tests: {report:?}"
    );
    assert!(
        report
            .impacted_files
            .iter()
            .any(|f| f.file_path == "src/app.blood"),
        "expected src/app.blood in impacted_files: {report:?}"
    );

    let impact = impact_edges(&conn, "shop.cart.add", 2).unwrap();
    assert!(
        impact.iter().any(|e| e.source_file == "src/app.blood"),
        "expected impact(shop.cart.add) to include src/app.blood: {impact:?}"
    );
}

#[test]
fn malformed_blood_file_is_recovered_and_flagged_in_doctor_parse_errors() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write(
        root.join("src/broken.blood"),
        r#"namespace broken

/* forbidden block comment */
pub fn truncated(x: u64

pub fn surviving() -> u64 {
    42
}
"#,
    );

    let conn = open_db(&root.join("code-graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    let items = outline(&conn, "src/broken.blood").unwrap();
    assert!(
        items.iter().any(|row| row.symbol.name == "surviving"),
        "expected surviving symbol after malformed decl: {items:?}"
    );

    let doc = doctor(&conn, dir.path(), &dir.path().join("code-graph.db")).unwrap();
    assert_eq!(doc.verdict, "FRESH");
    assert_eq!(doc.parse_errors.count, 1);
    assert_eq!(doc.parse_errors.sample, vec!["src/broken.blood"]);
}

#[test]
fn blood_bare_calls_stay_in_namespace_and_relative_qualifiers_take_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Two namespaces in the same file + a root-level `Line.total` to test
    // bare-call namespace isolation and relative-over-absolute precedence.
    write(
        root.join("src/multi.blood"),
        r#"struct Line {
    qty: u64
}

pub fn Line.total(l: Line) -> u64 {
    l.qty
}

namespace alpha

pub fn helper() -> u64 {
    1
}

namespace beta

pub fn helper() -> u64 {
    2
}

pub fn call_bare() -> u64 {
    helper()
}

pub fn call_missing_bare() -> u64 {
    only_in_alpha()
}

pub fn call_relative_line(l: Line) -> u64 {
    Line.total(l)
}
"#,
    );

    write(
        root.join("src/alpha_extra.blood"),
        r#"namespace alpha

pub fn only_in_alpha() -> u64 {
    99
}
"#,
    );

    write(
        root.join("src/beta_line.blood"),
        r#"namespace beta

pub struct Line {
    qty: u64
}

pub fn Line.total(l: Line) -> u64 {
    l.qty * 10
}
"#,
    );

    let conn = open_db(&root.join("code-graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    // `beta.call_bare` -> ONLY `beta.helper`, never `alpha.helper`.
    let bare_callees = graph_edges(&conn, "beta.call_bare", Direction::Outgoing).unwrap();
    assert_eq!(
        bare_callees.len(),
        1,
        "expected only beta.helper: {bare_callees:?}"
    );
    assert_eq!(bare_callees[0].target, "beta.helper");

    // `beta.call_missing_bare` -> must NOT cross namespaces to `alpha.only_in_alpha`.
    let missing_callees =
        graph_edges(&conn, "beta.call_missing_bare", Direction::Outgoing).unwrap();
    assert!(
        missing_callees.is_empty(),
        "bare call must not cross into alpha namespace: {missing_callees:?}"
    );

    // `beta.call_relative_line` -> relative `beta.Line.total` in `src/beta_line.blood`
    // must beat same-file root-level `Line.total`!
    let rel_callees = graph_edges(&conn, "beta.call_relative_line", Direction::Outgoing).unwrap();
    assert_eq!(
        rel_callees.len(),
        1,
        "expected only relative beta.Line.total: {rel_callees:?}"
    );
    assert_eq!(rel_callees[0].target, "beta.Line.total");
    assert_eq!(rel_callees[0].target_file, "src/beta_line.blood");
}

#[test]
fn blood_manifest_entry_not_hijacked_by_matching_dep_and_underscore_ns_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write(
        root.join("package.blood"),
        r#"Package {
    name: "app",
    version: "0.1.0",
    entry: "http.main",
    deps: [
        Dep { name: "http", version: "0.1.0" },
    ],
}
"#,
    );

    write(
        root.join("src/http.blood"),
        r#"namespace http

pub fn main() -> u64 {
    0
}
"#,
    );

    write(
        root.join("src/priv_ns.blood"),
        r#"namespace _internal.util

pub fn helper() -> u64 {
    1
}

namespace app._priv

pub fn caller() -> u64 {
    helper()
}
"#,
    );

    write(
        root.join("src/priv_multiline.blood"),
        r#"priv
fn unused_multiline_priv() -> u64 {
    42
}
"#,
    );

    let conn = open_db(&root.join("code-graph.db")).unwrap();
    init_schema(&conn).unwrap();
    sync_repo(&conn, root).unwrap();

    // `entry: "http.main"` must resolve to `http.main` even when `Dep { name: "http" }` exists.
    let entry_callees = graph_edges(&conn, "app", Direction::Outgoing).unwrap();
    assert_eq!(
        entry_callees.len(),
        1,
        "expected http.main: {entry_callees:?}"
    );
    assert_eq!(entry_callees[0].target, "http.main");

    // `explain_calls` must not report a misleading matched `Dep` import for `.blood` files.
    let explanations = explain_calls(&conn, "app", "main").unwrap();
    assert_eq!(explanations.len(), 1);
    assert!(
        explanations[0].matched_import.is_none(),
        "expected no matched_import for Blood Dep: {:?}",
        explanations[0]
    );

    // Underscore-prefixed namespaces stay isolated: `app._priv.caller` must not call `_internal.util.helper`.
    let priv_callees = graph_edges(&conn, "app._priv.caller", Direction::Outgoing).unwrap();
    assert!(
        priv_callees.is_empty(),
        "underscore namespace bare call leaked across namespaces: {priv_callees:?}"
    );

    // Multiline `priv\nfn unused_multiline_priv()` in a namespace-less file is
    // classified as high-confidence private dead code.
    let dead = dead_code(&conn, 50).unwrap();
    let priv_row = dead
        .symbols
        .iter()
        .find(|row| row.qualified_name == "unused_multiline_priv")
        .unwrap_or_else(|| panic!("expected unused_multiline_priv in dead_code: {dead:?}"));
    assert_eq!(
        priv_row.confidence, "high",
        "multiline priv must be recognized as private: {priv_row:?}"
    );

    // Incremental re-sync picks up edits to a Blood file.
    write(
        root.join("src/http.blood"),
        r#"namespace http

pub fn main() -> u64 {
    serve()
}

pub fn serve() -> u64 {
    200
}
"#,
    );
    sync_repo(&conn, root).unwrap();
    let updated = search_symbols(&conn, "serve", 10).unwrap();
    assert!(
        updated.iter().any(|s| s.qualified_name == "http.serve"),
        "expected incremental re-sync to index http.serve: {updated:?}"
    );
    let main_callees = graph_edges(&conn, "http.main", Direction::Outgoing).unwrap();
    assert!(
        main_callees.iter().any(|e| e.target == "http.serve"),
        "expected http.main -> http.serve after re-sync: {main_callees:?}"
    );
}

#[test]
fn blood_raw_identifiers_do_not_trigger_item_boundaries() {
    let content = r#"namespace app

pub fn expr() -> u64 =
    r#test()

pub fn params(
    r#type: u64
) -> u64 {
    r#type.foo()
}

pub fn keyword_raw() -> u64 {
    r#fn()
}
"#;
    let graph = extract_blood("src/app.blood", content, "hash").unwrap();
    assert!(!graph.parse_errors, "raw identifiers caused parse errors");
    for expected in ["app.expr", "app.params", "app.keyword_raw"] {
        assert!(
            graph.symbols.iter().any(|s| s.qualified_name == expected),
            "missing symbol {expected}: {:?}",
            graph.symbols
        );
    }
    let calls: Vec<(&str, CallKind)> = graph
        .calls
        .iter()
        .map(|c| (c.target_name.as_str(), c.kind))
        .collect();
    assert!(
        calls.contains(&("test", CallKind::Bare)),
        "line-initial raw call missing: {calls:?}"
    );
    assert!(
        calls.contains(&("fn", CallKind::Bare)),
        "keyword-named raw call missing: {calls:?}"
    );
    let foo_call = graph
        .calls
        .iter()
        .find(|c| c.target_name == "foo")
        .unwrap_or_else(|| panic!("r#type.foo() missing: {:?}", graph.calls));
    assert_eq!(foo_call.kind, CallKind::Member, "{foo_call:?}");
    assert_eq!(foo_call.qualifier.as_deref(), Some("type"));
}

#[test]
fn blood_typed_closure_params_stay_member_calls() {
    let content = r#"namespace app

pub fn typed(xs: Vec<Item>) -> u64 {
    let mapped = xs.map { entry: pkg.Item => entry.ok() }
    let other = xs.map { item: my_type => item.finish() }
    let generic = xs.map { item: Vec<Item> => item.len() }
    my_type.helper()
}
"#;
    let graph = extract_blood("src/app.blood", content, "hash").unwrap();
    assert!(
        !graph.parse_errors,
        "typed closure params caused parse errors"
    );
    let ok_call = graph
        .calls
        .iter()
        .find(|c| c.target_name == "ok")
        .unwrap_or_else(|| panic!("entry.ok() missing: {:?}", graph.calls));
    assert_eq!(ok_call.kind, CallKind::Member, "{ok_call:?}");
    assert_eq!(ok_call.qualifier.as_deref(), Some("entry"));
    let finish_call = graph
        .calls
        .iter()
        .find(|c| c.target_name == "finish")
        .unwrap_or_else(|| panic!("item.finish() missing: {:?}", graph.calls));
    assert_eq!(finish_call.kind, CallKind::Member, "{finish_call:?}");
    assert_eq!(finish_call.qualifier.as_deref(), Some("item"));
    let len_call = graph
        .calls
        .iter()
        .find(|c| c.target_name == "len")
        .unwrap_or_else(|| panic!("item.len() missing: {:?}", graph.calls));
    assert_eq!(len_call.kind, CallKind::Member, "{len_call:?}");
    assert_eq!(len_call.qualifier.as_deref(), Some("item"));
    assert_eq!(
        graph
            .calls
            .iter()
            .filter(|c| c.target_name == "map")
            .count(),
        3,
        "typed brace closures must keep the xs.map call: {:?}",
        graph.calls
    );
    let helper_call = graph
        .calls
        .iter()
        .find(|c| c.target_name == "helper")
        .unwrap_or_else(|| panic!("my_type.helper() missing: {:?}", graph.calls));
    assert_eq!(
        helper_call.kind,
        CallKind::Scoped,
        "closure parameter type was mistaken for a local: {helper_call:?}"
    );
    assert_eq!(helper_call.qualifier.as_deref(), Some("my_type"));
}

#[test]
fn blood_malformed_impl_does_not_swallow_following_function() {
    let content = r#"namespace app

impl Trait for
pub fn after() -> u64 {
    7
}
"#;
    let graph = extract_blood("src/app.blood", content, "hash").unwrap();
    assert!(graph.parse_errors, "malformed impl header must be reported");
    assert!(
        graph
            .symbols
            .iter()
            .any(|s| s.qualified_name == "app.after"),
        "following function was swallowed: {:?}",
        graph.symbols
    );
}

#[test]
fn blood_block_and_for_locals_scope_correctly() {
    let content = r#"namespace demo

pub fn run(xs: Vec<Item>, util: Box<Item>) {
    for item in Range { start: 0, end: 10 } {
        item.run()
    }
    item.after()
    for item2 in xs.map { y => y.next() } {
        item2.run()
    }
    item2.after()
    {
        let scoped = mk()
        scoped.work()
    }
    scoped.after()
    xs.map { util: Box<Item> => util.ok() }
    util.helper()
    {
        let util = other()
        util.shadowed()
    }
    util.outer()
    for nested in Range { start: Item { x: 1 }, end: 10 } {
        nested.work()
    }
    for blocky in { let b = mk(); b } {
        blocky.work()
    }
    for wrapped in (xs.map { y => y.next() }) {
        wrapped.work()
    }
    for arrayed in [Item { id: 1 }] {
        arrayed.work()
    }
    for branched in if cond {
        1
    }
    else {
        2
    } {
        branched.work()
    }
    for ghost in xs;
    ghost.helper()
    blocky.after()
    for upper in ITEMS {
        upper.work()
    }
    {
        let outer = mk()
        {
            let inner = mk()
            inner.deep()
        }
        inner.after()
        outer.work()
    }
    upper.after()
}
"#;
    let graph = extract_blood("src/scope.blood", content, "hash").unwrap();
    assert!(!graph.parse_errors, "scoping fixture caused parse errors");
    let kind_for = |target: &str, qualifier: &str| {
        graph
            .calls
            .iter()
            .find(|c| c.target_name == target && c.qualifier.as_deref() == Some(qualifier))
            .map(|c| c.kind)
    };
    assert_eq!(kind_for("run", "item"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "item"), Some(CallKind::Scoped));
    assert_eq!(kind_for("run", "item2"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "item2"), Some(CallKind::Scoped));
    assert_eq!(kind_for("work", "scoped"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "scoped"), Some(CallKind::Scoped));
    assert_eq!(kind_for("ok", "util"), Some(CallKind::Member));
    assert_eq!(kind_for("helper", "util"), Some(CallKind::Member));
    assert_eq!(kind_for("shadowed", "util"), Some(CallKind::Member));
    assert_eq!(kind_for("outer", "util"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "nested"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "blocky"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "wrapped"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "arrayed"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "branched"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "blocky"), Some(CallKind::Scoped));
    assert_eq!(kind_for("helper", "ghost"), Some(CallKind::Scoped));
    assert_eq!(kind_for("next", "y"), Some(CallKind::Member));
    assert_eq!(kind_for("work", "upper"), Some(CallKind::Member));
    assert_eq!(kind_for("deep", "inner"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "inner"), Some(CallKind::Scoped));
    assert_eq!(kind_for("work", "outer"), Some(CallKind::Member));
    assert_eq!(kind_for("after", "upper"), Some(CallKind::Scoped));
    assert_eq!(
        graph
            .calls
            .iter()
            .filter(|c| c.target_name == "next" && c.qualifier.as_deref() == Some("y"))
            .count(),
        2,
        "both closure iterable y.next() calls should be recorded"
    );
}

#[test]
fn blood_multiline_impl_target_keeps_container() {
    let content = r#"namespace app

impl Display for
    Line {
    fn fmt() -> u64 {
        1
    }
}
"#;
    let graph = extract_blood("src/app.blood", content, "hash").unwrap();
    assert!(
        !graph.parse_errors,
        "valid multiline impl reported parse errors"
    );
    assert!(
        graph
            .symbols
            .iter()
            .any(|s| s.qualified_name == "app.Line.fmt"),
        "multiline impl target container lost: {:?}",
        graph.symbols
    );
}
