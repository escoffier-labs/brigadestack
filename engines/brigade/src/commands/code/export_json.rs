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

fn module_key(file_path: &str) -> String {
    let clean = file_path.trim().trim_start_matches("./");
    if clean.is_empty() {
        return String::new();
    }
    let parts: Vec<&str> = clean.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 1 {
        return clean.to_string();
    }
    if parts.len() >= 2 {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts[0].to_string()
    }
}

struct FileGraph {
    files: BTreeSet<String>,
    edges: Vec<(String, String)>,
}

fn load_file_graph(binary: &Path, db_path: &Path, target: &Path) -> Option<FileGraph> {
    let db_str = db_path.to_string_lossy();
    let stdout = run_engine_stdout(
        binary,
        target,
        &["export", "--db", &db_str, "--format", "jsonl"],
    )?;
    let mut files = BTreeSet::new();
    let mut edges = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if let Some(path) = obj
            .get("file")
            .or_else(|| obj.get("path"))
            .and_then(Value::as_str)
        {
            if !path.is_empty() {
                files.insert(path.to_string());
            }
        }
        let src = obj
            .get("from_file")
            .or_else(|| obj.get("source_file"))
            .or_else(|| obj.get("source"))
            .and_then(Value::as_str);
        let dst = obj
            .get("to_file")
            .or_else(|| obj.get("target_file"))
            .or_else(|| obj.get("target"))
            .and_then(Value::as_str);
        if let (Some(s), Some(d)) = (src, dst) {
            if !s.is_empty() && !d.is_empty() && s != d {
                files.insert(s.to_string());
                files.insert(d.to_string());
                edges.push((s.to_string(), d.to_string()));
            }
        }
    }
    Some(FileGraph { files, edges })
}

fn build_module_map(graph: &FileGraph, changed_files: &[String]) -> Value {
    let changed_set: BTreeSet<&str> = changed_files.iter().map(String::as_str).collect();
    let mut mod_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for f in &graph.files {
        let m = module_key(f);
        if !m.is_empty() {
            mod_files.entry(m).or_default().push(f.clone());
        }
    }

    let mut edge_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (s, d) in &graph.edges {
        let ms = module_key(s);
        let md = module_key(d);
        if !ms.is_empty() && !md.is_empty() && ms != md {
            *edge_counts.entry((ms, md)).or_insert(0) += 1;
        }
    }

    let mut modules: Vec<(String, usize, bool)> = mod_files
        .iter()
        .map(|(m, files)| {
            let changed = files.iter().any(|f| changed_set.contains(f.as_str()));
            (m.clone(), files.len(), changed)
        })
        .collect();
    modules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    modules.truncate(MODULE_CAP);
    let kept: BTreeSet<&str> = modules.iter().map(|(m, _, _)| m.as_str()).collect();

    let mut edges: Vec<((String, String), usize)> = edge_counts
        .into_iter()
        .filter(|((s, d), _)| kept.contains(s.as_str()) && kept.contains(d.as_str()))
        .collect();
    edges.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    edges.truncate(EDGE_CAP);

    let mod_json: Vec<Value> = modules
        .iter()
        .map(|(m, count, changed)| {
            json!({
                "id": m,
                "file_count": count,
                "changed": changed,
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
        "total_modules": mod_files.len(),
        "total_files": graph.files.len(),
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
    for (s, d) in &graph.edges {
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
