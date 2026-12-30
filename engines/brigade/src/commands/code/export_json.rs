//! Versioned `brigade code export --json` (`brigade.code-graph-export.v1`).
//!
//! Mirrors `src/brigade/code_export.py`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use brigade_memory::fsio::resolve;
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use super::{CODE_GRAPH_BIN_ENV, CODE_GRAPH_BIN_NAME};
use crate::CommandOutcome;
use crate::commands::engine_bin::resolve_engine_bin;
use crate::commands::{expand_user, json_pretty};

const SCHEMA: &str = "brigade.code-graph-export.v1";
const SCHEMA_VERSION: u64 = 1;
const MODULE_CAP: usize = 15;
const EDGE_CAP: usize = 24;
const MAX_BLAST_HOPS: usize = 5;

fn parse_blast_hops(raw: &str, default: usize) -> usize {
    raw.trim()
        .parse::<usize>()
        .map(|v| v.clamp(1, MAX_BLAST_HOPS))
        .unwrap_or(default)
}

fn error_payload(message: &str) -> Value {
    json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "target": ".",
        "generated_at": Timestamp::now().isoformat(),
        "error": message,
    })
}

fn find_code_graph_db(target: &Path) -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("BRIGADE_CODE_GRAPH_DB") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    for rel in [
        ".brigade/code-graph/code-graph.db",
        ".brigade/code-graph/graph.db",
        ".brigade/code-graph.db",
        ".brigade/work/code-graph.db",
        "code-graph.db",
    ] {
        let p = target.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn run_engine_stdout(binary: &Path, target: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new(binary)
        .args(args)
        .current_dir(target)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_engine_json(binary: &Path, target: &Path, args: &[&str]) -> Option<Value> {
    let stdout = run_engine_stdout(binary, target, args)?;
    serde_json::from_str(&stdout).ok()
}

fn canonical_file_path(file_path: &str) -> Option<String> {
    let mut normalized = file_path.trim().replace('\\', "/");
    while let Some(stripped) = normalized.strip_prefix("./") {
        normalized = stripped.to_string();
    }
    let parts: Vec<&str> = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() || parts.contains(&".worktrees") {
        return None;
    }
    Some(parts.join("/"))
}

fn module_key(file_path: &str) -> String {
    let Some(canonical) = canonical_file_path(file_path) else {
        return String::new();
    };
    let parts: Vec<&str> = canonical.split('/').collect();
    if parts.is_empty() {
        return "(root)".to_string();
    }
    if let Some(idx) = parts.iter().position(|p| *p == "tests") {
        return parts[..=idx].join("/");
    }
    if parts[0] == "src" && parts.len() >= 4 {
        return parts[..3].join("/");
    }
    if parts[0] == "src" && parts.len() == 3 {
        return parts[..2].join("/");
    }
    if parts[0] == "engines" && parts.len() >= 4 {
        return parts[..3].join("/");
    }
    if parts[0] == "engines" && parts.len() == 3 {
        return parts[..2].join("/");
    }
    if parts.len() >= 2 {
        return parts[..parts.len() - 1].join("/");
    }
    parts[0].to_string()
}

fn module_label(module_id: &str) -> String {
    let parts: Vec<&str> = module_id.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.last().copied().unwrap_or(module_id);
    if name == "tests" && parts.len() >= 2 {
        return format!("{} tests", parts[parts.len() - 2]);
    }
    if name.is_empty() {
        module_id.to_string()
    } else {
        name.to_string()
    }
}

fn package_group(module_id: &str) -> String {
    let parts: Vec<&str> = module_id.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return "(root)".to_string();
    }
    if parts[0] == "src" {
        return parts.get(1).copied().unwrap_or("src").to_string();
    }
    if parts[0] == "engines" {
        return parts.get(1).copied().unwrap_or("engines").to_string();
    }
    if parts.last() == Some(&"tests") && parts.len() >= 2 {
        return format!("{} tests", parts[parts.len() - 2]);
    }
    parts[0].to_string()
}

fn is_test_path(file_path: &str) -> bool {
    file_path.split('/').any(|p| p == "tests")
}

struct FileGraph {
    nodes: BTreeMap<String, usize>,
    edges: Vec<(String, String, usize)>,
}

fn load_file_graph(binary: &Path, db_path: &Path, target: &Path) -> Option<FileGraph> {
    let db_str = db_path.to_string_lossy();
    let stdout = run_engine_stdout(
        binary,
        target,
        &[
            "export", "--db", &db_str, "--format", "jsonl", "--scope", "files",
        ],
    )?;
    let mut nodes: BTreeMap<String, usize> = BTreeMap::new();
    let mut edges: Vec<(String, String, usize)> = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let row_type = obj.get("type").and_then(Value::as_str);
        if row_type == Some("node") {
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                if let Some(canonical) = canonical_file_path(id) {
                    let syms = obj.get("symbols").and_then(Value::as_u64).unwrap_or(0) as usize;
                    nodes.entry(canonical).or_insert(syms);
                }
            }
            continue;
        }
        if row_type == Some("edge") {
            let src = obj.get("source").and_then(Value::as_str);
            let dst = obj.get("target").and_then(Value::as_str);
            if let (Some(s), Some(d)) = (src, dst) {
                if let (Some(cs), Some(cd)) = (canonical_file_path(s), canonical_file_path(d)) {
                    if cs != cd {
                        let weight = obj
                            .get("calls")
                            .or_else(|| obj.get("weight"))
                            .and_then(Value::as_u64)
                            .unwrap_or(1) as usize;
                        nodes.entry(cs.clone()).or_insert(0);
                        nodes.entry(cd.clone()).or_insert(0);
                        edges.push((cs, cd, weight));
                    }
                }
            }
        }
    }
    Some(FileGraph { nodes, edges })
}

fn build_module_map(graph: &FileGraph, changed_files: &[String]) -> Value {
    let changed_modules: BTreeSet<String> = changed_files
        .iter()
        .map(|p| module_key(p))
        .filter(|m| !m.is_empty())
        .collect();

    let mut module_symbols: BTreeMap<String, usize> = BTreeMap::new();
    let mut module_files: BTreeMap<String, usize> = BTreeMap::new();
    let mut files_by_module: BTreeMap<String, Vec<(String, usize)>> = BTreeMap::new();
    for (f, &sym_count) in &graph.nodes {
        let m = module_key(f);
        if m.is_empty() {
            continue;
        }
        *module_symbols.entry(m.clone()).or_insert(0) += sym_count;
        *module_files.entry(m.clone()).or_insert(0) += 1;
        files_by_module
            .entry(m)
            .or_default()
            .push((f.clone(), sym_count));
    }

    let mut edge_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut tests_for_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut seen_edge_files: BTreeSet<(String, String)> = BTreeSet::new();
    for (s, d, w) in &graph.edges {
        if !seen_edge_files.insert((s.clone(), d.clone())) {
            continue;
        }
        let ms = module_key(s);
        let md = module_key(d);
        if ms.is_empty() || md.is_empty() || ms == md {
            continue;
        }
        *edge_counts.entry((ms.clone(), md.clone())).or_insert(0) += *w;
        if is_test_path(s) && !is_test_path(d) {
            tests_for_module.entry(md).or_default().insert(s.clone());
        } else if is_test_path(d) && !is_test_path(s) {
            tests_for_module.entry(ms).or_default().insert(d.clone());
        }
    }

    let mut inbound_mods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut outbound_mods: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut inbound_weight: BTreeMap<String, usize> = BTreeMap::new();
    let mut outbound_weight: BTreeMap<String, usize> = BTreeMap::new();
    for ((s, d), &w) in &edge_counts {
        inbound_mods.entry(d.clone()).or_default().insert(s.clone());
        outbound_mods
            .entry(s.clone())
            .or_default()
            .insert(d.clone());
        *inbound_weight.entry(d.clone()).or_insert(0) += w;
        *outbound_weight.entry(s.clone()).or_insert(0) += w;
    }

    let mut ranked: Vec<String> = module_symbols.keys().cloned().collect();
    ranked.sort_by(|a, b| {
        let deg_a = inbound_mods.get(a).map_or(0, BTreeSet::len)
            + outbound_mods.get(a).map_or(0, BTreeSet::len);
        let deg_b = inbound_mods.get(b).map_or(0, BTreeSet::len)
            + outbound_mods.get(b).map_or(0, BTreeSet::len);
        let w_a = inbound_weight.get(a).copied().unwrap_or(0)
            + outbound_weight.get(a).copied().unwrap_or(0);
        let w_b = inbound_weight.get(b).copied().unwrap_or(0)
            + outbound_weight.get(b).copied().unwrap_or(0);
        let sym_a = module_symbols.get(a).copied().unwrap_or(0);
        let sym_b = module_symbols.get(b).copied().unwrap_or(0);
        deg_b
            .cmp(&deg_a)
            .then_with(|| w_b.cmp(&w_a))
            .then_with(|| sym_b.cmp(&sym_a))
            .then_with(|| a.cmp(b))
    });

    let mut shown_ids: Vec<String> = ranked
        .iter()
        .filter(|m| changed_modules.contains(*m))
        .cloned()
        .collect();
    for m in &ranked {
        if !changed_modules.contains(m) {
            shown_ids.push(m.clone());
        }
    }
    shown_ids.truncate(MODULE_CAP);
    let kept: BTreeSet<&str> = shown_ids.iter().map(String::as_str).collect();

    let mut edges: Vec<((String, String), usize)> = edge_counts
        .into_iter()
        .filter(|((s, d), _)| kept.contains(s.as_str()) && kept.contains(d.as_str()))
        .collect();
    edges.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    edges.truncate(EDGE_CAP);

    let mod_json: Vec<Value> = shown_ids
        .iter()
        .map(|m| {
            let mut top_files = files_by_module.get(m).cloned().unwrap_or_default();
            top_files.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top_files.truncate(5);
            let inbound_set = inbound_mods.get(m);
            let outbound_set = outbound_mods.get(m);
            let mut dependents: Vec<String> = inbound_set
                .map(|s| s.iter().map(|other| module_label(other)).collect())
                .unwrap_or_default();
            dependents.sort();
            let tests: Vec<String> = tests_for_module
                .get(m)
                .map(|s| s.iter().take(5).cloned().collect())
                .unwrap_or_default();
            let group = package_group(m);
            json!({
                "id": m,
                "label": module_label(m),
                "group": group,
                "package": group,
                "symbol_count": module_symbols.get(m).copied().unwrap_or(0),
                "file_count": module_files.get(m).copied().unwrap_or(0),
                "inbound": inbound_set.map_or(0, BTreeSet::len),
                "outbound": outbound_set.map_or(0, BTreeSet::len),
                "inbound_count": inbound_set.map_or(0, BTreeSet::len),
                "dependents": dependents,
                "top_files": top_files
                    .into_iter()
                    .map(|(path, symbol_count)| json!({"path": path, "symbol_count": symbol_count}))
                    .collect::<Vec<_>>(),
                "tests": tests,
                "attributed_tests": tests,
                "changed": changed_modules.contains(m),
            })
        })
        .collect();
    let edge_json: Vec<Value> = edges
        .iter()
        .map(|((s, d), w)| {
            json!({
                "from": s,
                "to": d,
                "weight": w,
            })
        })
        .collect();

    json!({
        "modules": mod_json,
        "edges": edge_json,
        "total_modules": module_symbols.len(),
        "total_files": graph.nodes.len(),
    })
}

fn focus_neighborhood(
    graph: &FileGraph,
    seed: &str,
    up_hops: usize,
    down_hops: usize,
    changed_modules: &BTreeSet<String>,
) -> Value {
    let mut out_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut in_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (s, d, _) in &graph.edges {
        let ms = module_key(s);
        let md = module_key(d);
        if !ms.is_empty() && !md.is_empty() && ms != md {
            out_adj.entry(ms.clone()).or_default().insert(md.clone());
            in_adj.entry(md).or_default().insert(ms);
        }
    }

    let bfs = |adj: &BTreeMap<String, BTreeSet<String>>, max_hops: usize| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::new();
        seen.insert(seed.to_string());
        queue.push_back((seed.to_string(), 0usize));
        let mut found = Vec::new();
        while let Some((node, depth)) = queue.pop_front() {
            if depth >= max_hops {
                continue;
            }
            if let Some(neighbors) = adj.get(&node) {
                for next in neighbors {
                    if seen.insert(next.clone()) {
                        found.push(next.clone());
                        queue.push_back((next.clone(), depth + 1));
                    }
                }
            }
        }
        found.sort();
        found
    };

    let upstream = bfs(&in_adj, up_hops);
    let downstream = bfs(&out_adj, down_hops);
    json!({
        "seed": seed,
        "up_hops": up_hops,
        "down_hops": down_hops,
        "upstream": upstream,
        "downstream": downstream,
        "seed_changed": changed_modules.contains(seed),
    })
}

fn git_changed_files(target: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .args(["status", "--porcelain", "-uall"])
        .current_dir(target)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut files = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.len() > 3 {
            let path = line[3..].trim();
            if !path.is_empty() {
                files.push(path.to_string());
            }
        }
    }
    files.sort();
    files.dedup();
    files
}

pub(super) fn run_export_json(target: Option<PathBuf>, forwarded: &[OsString]) -> CommandOutcome {
    let root = resolve(&expand_user(&target.unwrap_or_else(|| PathBuf::from("."))));
    if !root.is_dir() {
        return CommandOutcome::err(
            2,
            format!("error: --target is not a directory: {}", root.display()),
        );
    }

    let mut symbol: Option<String> = None;
    let mut overlay = false;
    let mut focus: Option<String> = None;
    let mut up_hops = 1usize;
    let mut down_hops = 1usize;
    let mut idx = 0usize;

    while idx < forwarded.len() {
        let token = forwarded[idx].to_string_lossy();
        match token.as_ref() {
            "--json" => {
                idx += 1;
            }
            "--overlay" => {
                overlay = true;
                idx += 1;
            }
            "--symbol" => {
                if idx + 1 >= forwarded.len() {
                    return CommandOutcome::err(2, "error: --symbol requires a value");
                }
                symbol = Some(forwarded[idx + 1].to_string_lossy().into_owned());
                idx += 2;
            }
            "--focus" => {
                if idx + 1 >= forwarded.len() {
                    return CommandOutcome::err(2, "error: --focus requires a value");
                }
                focus = Some(forwarded[idx + 1].to_string_lossy().into_owned());
                idx += 2;
            }
            "--up" => {
                if idx + 1 >= forwarded.len() {
                    return CommandOutcome::err(2, "error: --up requires a value");
                }
                up_hops = parse_blast_hops(&forwarded[idx + 1].to_string_lossy(), 1);
                idx += 2;
            }
            "--down" => {
                if idx + 1 >= forwarded.len() {
                    return CommandOutcome::err(2, "error: --down requires a value");
                }
                down_hops = parse_blast_hops(&forwarded[idx + 1].to_string_lossy(), 1);
                idx += 2;
            }
            "--format" | "--scope" | "--out" => {
                idx += if idx + 1 < forwarded.len() { 2 } else { 1 };
            }
            other => {
                if let Some(v) = other.strip_prefix("--symbol=") {
                    symbol = Some(v.to_string());
                } else if let Some(v) = other.strip_prefix("--focus=") {
                    focus = Some(v.to_string());
                } else if let Some(v) = other.strip_prefix("--up=") {
                    up_hops = parse_blast_hops(v, 1);
                } else if let Some(v) = other.strip_prefix("--down=") {
                    down_hops = parse_blast_hops(v, 1);
                }
                idx += 1;
            }
        }
    }

    let Ok(binary) = resolve_engine_bin(CODE_GRAPH_BIN_NAME, CODE_GRAPH_BIN_ENV, &[]) else {
        let payload = error_payload("brigade-code-graph is not installed; run `brigade setup`");
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    };

    let Some(db_path) = find_code_graph_db(&root) else {
        let payload = error_payload("code graph is not indexed; run `brigade code sync`");
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    };

    let db_str = db_path.to_string_lossy();
    let Some(stats) = run_engine_json(&binary, &root, &["stats", "--db", &db_str, "--json"]) else {
        let payload = error_payload("code graph stats unavailable");
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    };

    let Some(file_graph) = load_file_graph(&binary, &db_path, &root) else {
        let payload = error_payload("code graph export unavailable");
        return CommandOutcome {
            exit_code: 1,
            stdout: Some(json_pretty(&payload)),
            stderr: None,
        };
    };

    let changed_files = if overlay {
        git_changed_files(&root)
    } else {
        Vec::new()
    };
    let module_map = build_module_map(&file_graph, &changed_files);

    let mut payload = Map::new();
    payload.insert("schema".to_string(), json!(SCHEMA));
    payload.insert("schema_version".to_string(), json!(SCHEMA_VERSION));
    payload.insert("target".to_string(), json!("."));
    payload.insert(
        "generated_at".to_string(),
        json!(Timestamp::now().isoformat()),
    );
    payload.insert("stats".to_string(), stats);
    payload.insert("module_map".to_string(), module_map);

    if let Some(sym) = symbol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let impact = run_engine_json(&binary, &root, &["impact", sym, "--db", &db_str, "--json"])
            .unwrap_or_else(|| json!({"symbol": sym, "error": "impact unavailable"}));
        payload.insert("impact".to_string(), impact);
    }

    let mut changed_modules = BTreeSet::new();
    if overlay {
        for f in &changed_files {
            let m = module_key(f);
            if !m.is_empty() {
                changed_modules.insert(m);
            }
        }
        let cm_vec: Vec<String> = changed_modules.iter().cloned().collect();
        payload.insert(
            "change_overlay".to_string(),
            json!({
                "changed_files": changed_files,
                "changed_modules": cm_vec,
            }),
        );
    }

    let seed = focus
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            if changed_modules.len() == 1 {
                changed_modules.iter().next().cloned()
            } else {
                None
            }
        });
    if let Some(seed_mod) = seed {
        payload.insert(
            "blast_radius".to_string(),
            focus_neighborhood(&file_graph, &seed_mod, up_hops, down_hops, &changed_modules),
        );
    }

    CommandOutcome::ok(json_pretty(&Value::Object(payload)))
}
