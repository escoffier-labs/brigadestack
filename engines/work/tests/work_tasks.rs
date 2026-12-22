//! Core tests for `brigade_work::tasks`: add, graph plan, done, edge remove,
//! locking, atomicity, and Python schema v2 parity.

use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use brigade_work::error::ErrorKind;
use brigade_work::json::{self, Map, Value};
use brigade_work::ledger::{Ledger, REASON_DEPENDENCY_CYCLE, REASON_OPEN_CHILDREN};
use brigade_work::tasks::{
    AddTaskArgs, REASON_DUPLICATE_NODE_KEY, REASON_EDGE_NOT_FOUND, REASON_SELF_EDGE,
    REASON_TASK_NOT_FOUND, REASON_UNKNOWN_NODE_REF, REASON_UNKNOWN_SOURCE, REASON_UNKNOWN_TARGET,
    RemoveEdgeArgs, TASK_TEMPLATE_NAMES, add_task, apply_graph_plan, combined_acceptance,
    complete_task, lookup_template, parse_deps_spec, remove_edge, task_text_key,
};
use brigade_work::workspace::Workspace;
use tempfile::TempDir;

fn workspace() -> (TempDir, Workspace) {
    let dir = tempfile::tempdir().unwrap();
    let ws = Workspace::open(dir.path()).unwrap();
    (dir, ws)
}

fn write_ledger(ws: &Workspace, body: &str) {
    fs::create_dir_all(ws.work_root()).unwrap();
    fs::write(ws.tasks_path(), body).unwrap();
}

#[test]
fn add_task_creates_normalized_v2_task_and_dedupes() {
    let (_dir, ws) = workspace();
    let mut meta = Map::new();
    meta.insert("seat_class".into(), Value::str("mechanical"));
    meta.insert("spend_by".into(), Value::str("2026-12-31"));
    meta.insert("files".into(), json::string_array(["src/a.rs"]));
    meta.insert("symbols".into(), json::string_array(["run_add"]));

    let args = AddTaskArgs {
        text: "Ship Rust task mutations".into(),
        source: "manual".into(),
        metadata: Some(meta),
        task_type: "feature".into(),
        priority: "high".into(),
        acceptance: combined_acceptance(Some("vertical-slice"), &["Custom check".into()]),
        template: Some("vertical-slice".into()),
        dedupe: true,
        proposed_edges: Vec::new(),
    };
    let first = add_task(&ws, &args).unwrap();
    assert!(first.created);
    let id = first.task.get("id").and_then(Value::as_str).unwrap();
    assert!(id.contains("-ship-rust-task-mutations-"));
    assert_eq!(
        first.task.get("status").and_then(Value::as_str),
        Some("pending")
    );
    assert_eq!(
        first.task.get("type").and_then(Value::as_str),
        Some("feature")
    );
    assert_eq!(
        first.task.get("priority").and_then(Value::as_str),
        Some("high")
    );
    assert_eq!(
        first.task.get("template").and_then(Value::as_str),
        Some("vertical-slice")
    );
    let acceptance = first
        .task
        .get("acceptance")
        .and_then(Value::as_array)
        .unwrap();
    assert_eq!(acceptance.len(), 4);

    // Case- and whitespace-insensitive dedupe returns existing without rewriting.
    let mut dup_args = args.clone();
    dup_args.text = "  ship   rust task   mutations ".into();
    let second = add_task(&ws, &dup_args).unwrap();
    assert!(!second.created);
    assert_eq!(second.task.get("id").and_then(Value::as_str), Some(id));

    let ledger = Ledger::read(&ws).unwrap();
    assert_eq!(ledger.tasks().len(), 1);
}

#[test]
fn all_five_templates_have_acceptance_and_guidance() {
    assert_eq!(TASK_TEMPLATE_NAMES.len(), 5);
    for name in TASK_TEMPLATE_NAMES {
        let tpl = lookup_template(name).expect("template exists");
        assert!(!tpl.acceptance.is_empty(), "{name}");
        assert!(!tpl.guidance.is_empty(), "{name}");
    }
}

#[test]
fn add_task_with_deps_rolls_back_on_invalid_endpoint() {
    let (_dir, ws) = workspace();
    let upstream = add_task(
        &ws,
        &AddTaskArgs {
            text: "Upstream".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let upstream_id = upstream.task.get("id").and_then(Value::as_str).unwrap();

    // Valid deps: blocks and discovered-from.
    let proposed = parse_deps_spec(
        &[
            format!("blocks:{upstream_id}"),
            format!("discovered-from:{upstream_id}"),
        ],
        "self",
    )
    .unwrap();
    let downstream = add_task(
        &ws,
        &AddTaskArgs {
            text: "Downstream".into(),
            proposed_edges: proposed,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(downstream.edges.len(), 2);

    // Invalid endpoint must fail and leave task count unchanged.
    let bad_deps = parse_deps_spec(&["blocks:nonexistent-id".into()], "self").unwrap();
    let err = add_task(
        &ws,
        &AddTaskArgs {
            text: "Should not persist".into(),
            proposed_edges: bad_deps,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Edge);
    assert_eq!(Ledger::read(&ws).unwrap().tasks().len(), 2);
}

#[test]
fn graph_plan_dry_run_apply_and_rejections() {
    let (_dir, ws) = workspace();
    let plan = json::parse(
        r#"{
            "nodes": [
                {"key": "a", "text": "Node A", "extra_field": 1},
                {"key": "b", "text": "Node B", "priority": "high"}
            ],
            "edges": [
                {"source": "a", "target": "b", "type": "blocks"}
            ]
        }"#,
    )
    .unwrap();

    // Dry-run does not create .brigade/work/tasks.json.
    let dry = apply_graph_plan(&ws, &plan, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.key_map.get("a"), Some(&None));
    assert!(
        dry.warnings
            .iter()
            .any(|w| w == "unknown node field: extra_field")
    );
    assert!(!ws.tasks_path().exists());

    // Dry-run rejects invalid dispatch metadata on graph nodes just like real import.
    let bad_meta_plan = json::parse(
        r#"{"nodes":[{"key":"a","text":"A","metadata":{"seat_class":"frontier"}}],"edges":[]}"#,
    )
    .unwrap();
    let bad_meta_err = apply_graph_plan(&ws, &bad_meta_plan, true).unwrap_err();
    assert_eq!(bad_meta_err.exit_code, 2);
    assert!(!ws.tasks_path().exists());

    // Null `nodes` falls back to `tasks`, whereas explicit empty `nodes: []` is rejected.
    let alias_plan =
        json::parse(r#"{"nodes": null, "tasks": [{"key": "t1", "text": "Alias node"}]}"#).unwrap();
    let alias_dry = apply_graph_plan(&ws, &alias_plan, true).unwrap();
    assert_eq!(alias_dry.key_map.len(), 1);
    assert!(alias_dry.key_map.contains_key("t1"));
    let empty_nodes_plan =
        json::parse(r#"{"nodes": [], "tasks": [{"key": "t1", "text": "Should not import"}]}"#)
            .unwrap();
    let empty_nodes_err = apply_graph_plan(&ws, &empty_nodes_plan, true).unwrap_err();
    assert_eq!(empty_nodes_err.exit_code, 2);

    // Apply writes tasks and edges atomically.
    let applied = apply_graph_plan(&ws, &plan, false).unwrap();
    assert!(!applied.dry_run);
    let id_a = applied.key_map.get("a").and_then(|v| v.as_deref()).unwrap();
    let id_b = applied.key_map.get("b").and_then(|v| v.as_deref()).unwrap();
    assert_ne!(id_a, id_b);
    assert_eq!(applied.edges.len(), 1);
    let ledger = Ledger::read(&ws).unwrap();
    assert_eq!(ledger.tasks().len(), 2);
    assert_eq!(ledger.edges().len(), 1);

    // Cycle, duplicate key, unknown ref, and self-edge all fail without writing.
    let bad_plans = [
        (
            r#"{"nodes":[{"key":"x","text":"X"},{"key":"y","text":"Y"}],"edges":[{"source":"x","target":"y","type":"blocks"},{"source":"y","target":"x","type":"blocks"}]}"#,
            REASON_DEPENDENCY_CYCLE,
        ),
        (
            r#"{"nodes":[{"key":"x","text":"X"},{"key":"x","text":"X2"}],"edges":[]}"#,
            REASON_DUPLICATE_NODE_KEY,
        ),
        (
            r#"{"nodes":[{"key":"x","text":"X"}],"edges":[{"source":"x","target":"missing","type":"blocks"}]}"#,
            REASON_UNKNOWN_NODE_REF,
        ),
        (
            r#"{"nodes":[{"key":"x","text":"X"}],"edges":[{"source":"x","target":"x","type":"blocks"}]}"#,
            REASON_SELF_EDGE,
        ),
    ];
    for (raw, expected_reason) in bad_plans {
        let val = json::parse(raw).unwrap();
        let err = apply_graph_plan(&ws, &val, false).unwrap_err();
        assert_eq!(err.reason, expected_reason);
    }
    assert_eq!(Ledger::read(&ws).unwrap().tasks().len(), 2);
}

#[test]
fn complete_task_handles_prefix_ambiguous_open_children_and_side_effects() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {"id": "20260101-000000-parent-aaa111", "text": "Parent epic", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-01-01T00:00:00+00:00", "updated_at": "2026-01-01T00:00:00+00:00", "custom_python_field": "keep-me"},
                {"id": "20260101-000001-child-bbb222", "text": "Child task", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-01-01T00:00:01+00:00", "updated_at": "2026-01-01T00:00:01+00:00"},
                {"id": "20260101-000002-down-ccc333", "text": "Downstream task", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "2026-01-01T00:00:02+00:00", "updated_at": "2026-01-01T00:00:02+00:00"}
            ],
            "edges": [
                {"id": "edge-1111111111", "source": "20260101-000000-parent-aaa111", "target": "20260101-000001-child-bbb222", "type": "parent-child"},
                {"id": "edge-2222222222", "source": "20260101-000001-child-bbb222", "target": "20260101-000002-down-ccc333", "type": "blocks"}
            ]
        }"#,
    );

    // Ambiguous prefix fails with task_not_found (exit 1), matching Python _find_task.
    let ambig = complete_task(&ws, "20260101-00000", false).unwrap_err();
    assert_eq!(ambig.reason, REASON_TASK_NOT_FOUND);
    assert_eq!(ambig.exit_code, 1);

    // Parent with open child refuses without force (exit 2).
    let open = complete_task(&ws, "20260101-000000-parent", false).unwrap_err();
    assert_eq!(open.reason, REASON_OPEN_CHILDREN);
    assert_eq!(open.exit_code, 2);

    // Closing child via unique prefix unblocks downstream and reports completable parent.
    let child_done = complete_task(&ws, "20260101-000001-child", false).unwrap();
    assert_eq!(child_done.task_id, "20260101-000001-child-bbb222");
    assert!(!child_done.forced);
    assert_eq!(child_done.newly_unblocked.len(), 1);
    assert_eq!(
        child_done.newly_unblocked[0].id,
        "20260101-000002-down-ccc333"
    );
    assert_eq!(child_done.completable_parents.len(), 1);
    assert_eq!(
        child_done.completable_parents[0].id,
        "20260101-000000-parent-aaa111"
    );

    // Closing parent now succeeds and preserves custom Python fields.
    let parent_done = complete_task(&ws, "20260101-000000-parent", false).unwrap();
    assert_eq!(parent_done.status, "done");
    let ledger = Ledger::read(&ws).unwrap();
    let parent = ledger.find_task("20260101-000000-parent-aaa111").unwrap();
    assert_eq!(
        parent.get("custom_python_field").and_then(Value::as_str),
        Some("keep-me")
    );
    assert!(parent.get("completed_at").and_then(Value::as_str).is_some());
}

#[test]
fn complete_task_force_closes_parent_with_open_children() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {"id": "parent-1", "text": "Parent", "status": "pending"},
                {"id": "child-1", "text": "Child", "status": "pending"}
            ],
            "edges": [
                {"id": "edge-pc", "source": "parent-1", "target": "child-1", "type": "parent-child"}
            ]
        }"#,
    );

    let forced = complete_task(&ws, "parent-1", true).unwrap();
    assert!(forced.forced);
    assert_eq!(forced.status, "done");
}

#[test]
fn remove_edge_by_id_by_endpoints_prefix_and_dangling_preserves_other_edges() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {"id": "task-alpha-111", "text": "Alpha", "status": "pending"},
                {"id": "task-beta-222", "text": "Beta", "status": "pending"}
            ],
            "edges": [
                {"id": "edge-aaa", "source": "task-alpha-111", "target": "task-beta-222", "type": "blocks"},
                {"id": "edge-bbb", "source": "task-alpha-111", "target": "task-beta-222", "type": "parent-child"},
                {"id": "edge-dangling", "source": "missing-src", "target": "task-beta-222", "type": "discovered-from"}
            ]
        }"#,
    );

    // Remove by id.
    let r1 = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            edge_id: Some("edge-aaa".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r1.len(), 1);
    assert_eq!(r1[0].id.as_deref(), Some("edge-aaa"));

    // Remove by unique prefixes + type.
    let r2 = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            source: Some("task-alpha".into()),
            target: Some("task-beta".into()),
            edge_type: Some("parent-child".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r2.len(), 1);
    assert_eq!(r2[0].id.as_deref(), Some("edge-bbb"));

    // Remove dangling edge by literal missing endpoint id.
    let r3 = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            source: Some("missing-src".into()),
            target: Some("task-beta-222".into()),
            edge_type: Some("discovered-from".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(r3.len(), 1);
    assert_eq!(r3[0].id.as_deref(), Some("edge-dangling"));

    // Removing again returns edge_not_found (exit 1).
    let not_found = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            edge_id: Some("edge-dangling".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(not_found.reason, REASON_EDGE_NOT_FOUND);
    assert_eq!(not_found.exit_code, 1);

    // Tasks remain intact.
    assert_eq!(Ledger::read(&ws).unwrap().tasks().len(), 2);
}

#[test]
fn concurrent_add_task_writes_are_serialized_and_atomic() {
    let (_dir, ws) = workspace();
    let ws = Arc::new(ws);
    let workers = 8;
    let barrier = Arc::new(Barrier::new(workers));
    let mut handles = Vec::with_capacity(workers);

    for i in 0..workers {
        let ws = Arc::clone(&ws);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            add_task(
                &ws,
                &AddTaskArgs {
                    text: format!("Concurrent task {i}"),
                    ..Default::default()
                },
            )
            .unwrap()
        }));
    }

    for h in handles {
        let res = h.join().unwrap();
        assert!(res.created);
    }

    let ledger = Ledger::read(&ws).unwrap();
    assert_eq!(ledger.tasks().len(), workers);
    assert!(!ws.tasks_lock_path().exists());
}

#[test]
fn task_text_key_folds_case_and_python_whitespace() {
    assert_eq!(task_text_key("  Straße\u{1c}Σ\tSHIP  "), "strasse σ ship");
}

#[test]
fn add_task_dedupe_requires_pending_status_key_not_null() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {"id": "null-status-1", "text": "Ship it", "status": null}
            ]
        }"#,
    );
    let created = add_task(
        &ws,
        &AddTaskArgs {
            text: "Ship it".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(created.created, "null status must not count as pending");
    assert_eq!(Ledger::read(&ws).unwrap().tasks().len(), 2);

    // The newly added pending task still dedupes on a repeat.
    let duplicate = add_task(
        &ws,
        &AddTaskArgs {
            text: " ship  IT ".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(!duplicate.created);
    assert_eq!(Ledger::read(&ws).unwrap().tasks().len(), 2);
}

#[test]
fn graph_plan_nodes_null_falls_back_to_tasks_alias() {
    let (_dir, ws) = workspace();
    let plan = json::parse(
        r#"{
            "nodes": null,
            "tasks": [
                {"key": "t", "text": "Task alias node"}
            ]
        }"#,
    )
    .unwrap();
    let dry = apply_graph_plan(&ws, &plan, true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.key_map.get("t"), Some(&None));
    assert!(!ws.tasks_path().exists());

    let applied = apply_graph_plan(&ws, &plan, false).unwrap();
    assert_eq!(applied.key_map.len(), 1);
    assert!(Ledger::read(&ws).unwrap().tasks().len() == 1);
}

#[test]
fn reconcile_footprint_preserves_core_fields_filters_paths_and_drops_degrade() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {
                    "id": "task-1",
                    "text": "Task with footprint",
                    "status": "pending",
                    "metadata": {
                        "owner": "keep",
                        "footprint": {
                            "phase": "predicted",
                            "files": ["src/a.rs", "/abs/secret", "src/b.rs", "../escape"],
                            "symbol_ids": ["sym-a", "sym-a"],
                            "symbols": ["ignored-fallback"],
                            "snapshot_hash": "abc123",
                            "degraded": true,
                            "degraded_reason": "graphtrail unavailable"
                        }
                    }
                }
            ]
        }"#,
    );
    let done = complete_task(&ws, "task-1", false).unwrap();
    let fp = done.footprint.as_ref().and_then(Value::as_object).unwrap();
    assert_eq!(
        fp.get("files").and_then(Value::as_array).unwrap(),
        &vec![Value::str("src/a.rs"), Value::str("src/b.rs")]
    );
    assert_eq!(
        fp.get("symbol_ids").and_then(Value::as_array).unwrap(),
        &vec![Value::str("sym-a")]
    );
    assert_eq!(
        fp.get("snapshot_hash").and_then(Value::as_str),
        Some("abc123")
    );
    assert_eq!(fp.get("phase").and_then(Value::as_str), Some("reconciled"));
    assert!(fp.get("degraded").is_none());
    assert!(fp.get("degraded_reason").is_none());
    let ledger = Ledger::read(&ws).unwrap();
    let task = ledger.find_task("task-1").unwrap();
    assert_eq!(
        task.get("metadata")
            .and_then(|m| m.get("owner"))
            .and_then(Value::as_str),
        Some("keep")
    );
}

#[test]
fn remove_edge_rejects_partial_or_unknown_selectors() {
    let (_dir, ws) = workspace();
    write_ledger(
        &ws,
        r#"{
            "version": 2,
            "tasks": [
                {"id": "task-a", "text": "A", "status": "pending"},
                {"id": "task-b", "text": "B", "status": "pending"}
            ],
            "edges": [
                {"id": "edge-ab", "source": "task-a", "target": "task-b", "type": "blocks"},
                {"id": "edge-unknown", "source": "task-a", "target": "task-b", "type": "other"}
            ]
        }"#,
    );
    let partial = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            source: Some("task-a".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(partial.reason, "missing_selector");
    assert_eq!(partial.exit_code, 2);

    let unknown_source = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            source: Some("missing".into()),
            target: Some("task-b".into()),
            edge_type: Some("blocks".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(unknown_source.reason, REASON_UNKNOWN_SOURCE);
    assert_eq!(unknown_source.exit_code, 1);

    let unknown_target = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            source: Some("task-a".into()),
            target: Some("missing".into()),
            edge_type: Some("blocks".into()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(unknown_target.reason, REASON_UNKNOWN_TARGET);
    assert_eq!(unknown_target.exit_code, 1);

    // Removing by id preserves an unknown-type edge untouched.
    let removed = remove_edge(
        &ws,
        &RemoveEdgeArgs {
            edge_id: Some("edge-ab".into()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(removed.len(), 1);
    let edges = Ledger::read(&ws).unwrap().edges();
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].id.as_deref(), Some("edge-unknown"));
    assert_eq!(edges[0].edge_type, "other");
}
