//! Changed files to statically attributed tests, in one BFS over call edges.
//!
//! The caller supplies the changed files (usually `git diff --name-only`);
//! Brigade Code Graph walks incoming call edges from every symbol in those files and
//! reports which test files reach them. "Statically attributed" is a lower
//! bound on real coverage, never "tested": fixtures, dynamic dispatch, and
//! harness-driven tests are invisible to call edges, and Rust `#[cfg(test)]`
//! modules inside source files count as source, not tests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use anyhow::Result;
use rusqlite::{Connection, params};
use serde::Serialize;

use crate::query::graph::normalize_depth;

/// Default caller-BFS depth for affected-test attribution.
pub const DEFAULT_AFFECTED_DEPTH: usize = 3;
/// How many files each report list holds at most.
pub const AFFECTED_FILE_CAP: usize = 500;
/// How many per-nodeid static edges an affected report holds at most.
pub const AFFECTED_EDGE_CAP: usize = 5_000;

/// In-band honesty note for affected-test reports.
pub const AFFECTED_ATTRIBUTION: &str = "tests statically attributed through incoming call \
     edges; a lower bound, not coverage. Absence here does not mean untested (fixtures, \
     dynamic dispatch, and harness-driven tests are invisible to call edges).";

#[derive(Debug, Serialize)]
pub struct AffectedReport {
    pub attribution: &'static str,
    pub depth: usize,
    /// Input files found in the index.
    pub changed_files: Vec<String>,
    /// Input files the index does not know (not indexed, ignored, or unsupported language).
    pub missing_files: Vec<String>,
    /// Test files whose symbols statically reach a changed symbol.
    pub affected_tests: Vec<AffectedFile>,
    /// Non-test files whose symbols statically reach a changed symbol.
    pub impacted_files: Vec<AffectedFile>,
    pub truncated: bool,
    /// Per-nodeid static edges (`<file_path>::<symbol>` -> changed files/symbols)
    /// for affected tests whose exact test nodeids are statically determinable.
    pub static_edges: Vec<StaticTestEdge>,
    /// Affected test files for which exact per-nodeid edges could not be
    /// determined and callers should fall back to file-level selection.
    pub file_level_fallbacks: Vec<String>,
    /// Honesty/fallback gap codes (unsupported language, module-scope/helper
    /// fallback, or edge truncation).
    pub gaps: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct AffectedFile {
    pub file_path: String,
    /// Shortest caller-path length from this file to a changed symbol.
    /// 0 means the file itself changed.
    pub min_hops: usize,
    /// Up to five reached symbols in this file, nearest first.
    pub via: Vec<String>,
}

/// Static reachability edge from one runnable test nodeid to changed files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StaticTestEdge {
    /// Stable test nodeid (`<file_path>::<symbol>`).
    pub nodeid: String,
    /// Repo-relative test file path (matches `affected_tests[].file_path`).
    pub file_path: String,
    /// Changed files statically reached from this test nodeid, sorted.
    pub files: Vec<String>,
    /// Changed symbols (qualified names) statically reached from this test nodeid, sorted.
    pub symbols: Vec<String>,
    /// Shortest caller-path length from this test nodeid to a changed symbol.
    pub min_hops: usize,
}

struct SymbolMeta {
    kind: String,
    name: String,
    qualified_name: String,
    file_path: String,
    signature: String,
}

/// Which test files (and other dependents) statically reach the changed files.
pub fn affected(conn: &Connection, files: &[String], depth: usize) -> Result<AffectedReport> {
    let depth = normalize_depth(depth);
    let mut changed_files = Vec::new();
    let mut missing_files = Vec::new();
    for file in files {
        let known: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM files WHERE path = ?1)",
            params![file],
            |row| row.get(0),
        )?;
        if known {
            changed_files.push(file.clone());
        } else {
            missing_files.push(file.clone());
        }
    }
    changed_files.sort();
    changed_files.dedup();
    missing_files.sort();
    missing_files.dedup();

    // File path -> language, used to format test nodeids and report unsupported
    // per-nodeid languages honestly.
    let mut file_languages: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT path, language FROM files")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (path, language) = row?;
            file_languages.insert(path, language);
        }
    }

    // Symbol id -> metadata. One pass; the whole map is a few MB even on
    // large repos, far below the cost of per-symbol queries in the BFS.
    let mut symbols: HashMap<String, SymbolMeta> = HashMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id, kind, name, qualified_name, file_path, COALESCE(signature, '') FROM symbols",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                SymbolMeta {
                    kind: row.get::<_, String>(1)?,
                    name: row.get::<_, String>(2)?,
                    qualified_name: row.get::<_, String>(3)?,
                    file_path: row.get::<_, String>(4)?,
                    signature: row.get::<_, String>(5)?,
                },
            ))
        })?;
        for row in rows {
            let (id, meta) = row?;
            symbols.insert(id, meta);
        }
    }

    // Incoming adjacency: callee -> callers.
    let mut callers: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT source, target FROM edges WHERE kind = 'calls'")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (source, target) = row?;
            callers.entry(target).or_default().push(source);
        }
    }

    let mut symbols_by_file: HashMap<&str, Vec<&str>> = HashMap::new();
    for (id, meta) in &symbols {
        symbols_by_file
            .entry(meta.file_path.as_str())
            .or_default()
            .push(id.as_str());
    }

    // Run one bounded-depth BFS per changed file so each reached symbol tracks
    // its exact minimum hop distance AND every changed file/symbol it reaches
    // within `depth`.
    let changed_set: HashSet<&str> = changed_files.iter().map(String::as_str).collect();
    let mut reached: HashMap<&str, usize> = HashMap::new();
    let mut reached_files: HashMap<&str, BTreeSet<usize>> = HashMap::new();
    let mut reached_symbols: HashMap<&str, BTreeSet<&str>> = HashMap::new();

    for (file_idx, changed_file) in changed_files.iter().enumerate() {
        let Some(seed_ids) = symbols_by_file.get(changed_file.as_str()) else {
            continue;
        };
        let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
        let mut local_hops: HashMap<&str, usize> = HashMap::new();
        let mut local_syms: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        let mut sym_frontier: HashMap<&str, BTreeSet<&str>> = HashMap::new();
        for &sym_id in seed_ids {
            let qname = symbols[sym_id].qualified_name.as_str();
            local_hops.insert(sym_id, 0);
            local_syms.entry(sym_id).or_default().insert(qname);
            sym_frontier.entry(sym_id).or_default().insert(qname);
            queue.push_back((sym_id, 0));
        }

        // Exact minimum hop distance per reached symbol within `depth`.
        while let Some((symbol_id, hops)) = queue.pop_front() {
            if hops >= depth {
                continue;
            }
            let Some(sources) = callers.get(symbol_id) else {
                continue;
            };
            for source in sources {
                let src = source.as_str();
                if !local_hops.contains_key(src) {
                    local_hops.insert(src, hops + 1);
                    queue.push_back((src, hops + 1));
                }
            }
        }

        // Deterministic `depth`-round symbol propagation so multi-path DAGs
        // collect every changed symbol reachable within `depth`, regardless of
        // BFS pop order or path length differences.
        for _ in 0..depth {
            if sym_frontier.is_empty() {
                break;
            }
            let mut next_frontier: HashMap<&str, BTreeSet<&str>> = HashMap::new();
            for (symbol_id, syms) in sym_frontier {
                let Some(sources) = callers.get(symbol_id) else {
                    continue;
                };
                for source in sources {
                    let src = source.as_str();
                    let dest = local_syms.entry(src).or_default();
                    for &sym in &syms {
                        if dest.insert(sym) {
                            next_frontier.entry(src).or_default().insert(sym);
                        }
                    }
                }
            }
            sym_frontier = next_frontier;
        }

        for (sym_id, hops) in local_hops {
            reached
                .entry(sym_id)
                .and_modify(|existing| {
                    if hops < *existing {
                        *existing = hops;
                    }
                })
                .or_insert(hops);
            reached_files.entry(sym_id).or_default().insert(file_idx);
            if let Some(syms) = local_syms.remove(sym_id) {
                reached_symbols.entry(sym_id).or_default().extend(syms);
            }
        }
    }

    // Group reached symbols by file, keeping the nearest first.
    let mut per_file: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
    let mut per_file_ids: HashMap<&str, Vec<(&str, usize)>> = HashMap::new();
    for (&symbol_id, &hops) in &reached {
        let Some(meta) = symbols.get(symbol_id) else {
            continue;
        };
        per_file
            .entry(meta.file_path.as_str())
            .or_default()
            .push((hops, meta.name.as_str()));
        per_file_ids
            .entry(meta.file_path.as_str())
            .or_default()
            .push((symbol_id, hops));
    }

    let mut affected_tests = Vec::new();
    let mut impacted_files = Vec::new();
    for (file, mut hits) in per_file {
        hits.sort();
        let min_hops = hits.first().map_or(0, |(hops, _)| *hops);
        let is_test = is_test_file(file);
        if !is_test && changed_set.contains(file) {
            // The changed source files themselves are the input, not a finding.
            continue;
        }
        let row = AffectedFile {
            file_path: file.to_string(),
            min_hops,
            via: hits
                .into_iter()
                .map(|(_, name)| name.to_string())
                .take(5)
                .collect(),
        };
        if is_test {
            affected_tests.push(row);
        } else {
            impacted_files.push(row);
        }
    }
    let sort_key = |row: &AffectedFile| (row.min_hops, row.file_path.clone());
    affected_tests.sort_by_key(sort_key);
    impacted_files.sort_by_key(sort_key);
    let mut truncated =
        affected_tests.len() > AFFECTED_FILE_CAP || impacted_files.len() > AFFECTED_FILE_CAP;
    affected_tests.truncate(AFFECTED_FILE_CAP);
    impacted_files.truncate(AFFECTED_FILE_CAP);

    // Export per-nodeid static edges for each affected test file whose exact
    // runnable test nodeids are determinable; fall back to file-level + gap
    // otherwise.
    let mut merged_edges: BTreeMap<String, StaticTestEdge> = BTreeMap::new();
    let mut file_level_fallbacks: Vec<String> = Vec::new();
    let mut gaps: Vec<String> = Vec::new();

    for row in &affected_tests {
        let file = row.file_path.as_str();
        let lang = file_languages
            .get(file)
            .map(String::as_str)
            .unwrap_or("unknown");
        if !supports_exact_test_nodeids(lang) {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!("exact_nodeids_unsupported:{lang}:{file}"));
            continue;
        }

        let Some(hits) = per_file_ids.get(file) else {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!("exact_nodeids_fallback:no_test_symbols:{file}"));
            continue;
        };

        if hits.iter().any(|(sym_id, _)| {
            symbols
                .get(*sym_id)
                .is_some_and(|meta| meta.kind == "module" && meta.name == "<module>")
        }) {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!("exact_nodeids_fallback:module_scope:{file}"));
            continue;
        }

        let mut test_syms: Vec<(&str, &SymbolMeta, usize)> = Vec::new();
        let mut non_test_syms: Vec<&str> = Vec::new();
        for &(sym_id, hops) in hits {
            let Some(meta) = symbols.get(sym_id) else {
                continue;
            };
            if is_test_symbol(lang, sym_id, meta, &callers, &symbols) {
                test_syms.push((sym_id, meta, hops));
            } else {
                non_test_syms.push(sym_id);
            }
        }

        if test_syms.is_empty() {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!("exact_nodeids_fallback:no_test_symbols:{file}"));
            continue;
        }

        let has_unattributed_helper = non_test_syms.iter().any(|&sym_id| {
            let intra_callers = intra_file_callers(sym_id, file, &callers, &symbols);
            intra_callers.is_empty()
                || intra_callers
                    .iter()
                    .any(|caller| !reached.contains_key(caller))
        });
        if has_unattributed_helper {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!("exact_nodeids_fallback:unattributed_helper:{file}"));
            continue;
        }

        if lang == "python"
            && python_has_inherited_test_class(file, &test_syms, &symbols_by_file, &symbols)
        {
            file_level_fallbacks.push(file.to_string());
            gaps.push(format!(
                "exact_nodeids_fallback:inherited_test_class:{file}"
            ));
            continue;
        }

        for (sym_id, meta, hops) in test_syms {
            let nodeid = format_test_nodeid(lang, file, &meta.qualified_name);
            let edge_files: Vec<String> = reached_files
                .get(sym_id)
                .map(|idxs| idxs.iter().map(|&i| changed_files[i].clone()).collect())
                .unwrap_or_default();
            let edge_symbols: Vec<String> = reached_symbols
                .get(sym_id)
                .map(|syms| syms.iter().map(|s| (*s).to_string()).collect())
                .unwrap_or_default();
            merged_edges
                .entry(nodeid.clone())
                .and_modify(|existing| {
                    if hops < existing.min_hops {
                        existing.min_hops = hops;
                    }
                    let mut merged_files: BTreeSet<String> =
                        existing.files.iter().cloned().collect();
                    merged_files.extend(edge_files.iter().cloned());
                    existing.files = merged_files.into_iter().collect();
                    let mut merged_syms: BTreeSet<String> =
                        existing.symbols.iter().cloned().collect();
                    merged_syms.extend(edge_symbols.iter().cloned());
                    existing.symbols = merged_syms.into_iter().collect();
                })
                .or_insert(StaticTestEdge {
                    nodeid,
                    file_path: file.to_string(),
                    files: edge_files,
                    symbols: edge_symbols,
                    min_hops: hops,
                });
        }
    }

    let mut static_edges: Vec<StaticTestEdge> = merged_edges.into_values().collect();
    static_edges.sort_by(|a, b| a.min_hops.cmp(&b.min_hops).then(a.nodeid.cmp(&b.nodeid)));
    if static_edges.len() > AFFECTED_EDGE_CAP {
        truncated = true;
        static_edges.truncate(AFFECTED_EDGE_CAP);
        gaps.push("static_edges_truncated".to_string());
    }
    file_level_fallbacks.sort();
    file_level_fallbacks.dedup();
    gaps.sort();
    gaps.dedup();

    Ok(AffectedReport {
        attribution: AFFECTED_ATTRIBUTION,
        depth,
        changed_files,
        missing_files,
        affected_tests,
        impacted_files,
        truncated,
        static_edges,
        file_level_fallbacks,
        gaps,
    })
}

fn supports_exact_test_nodeids(lang: &str) -> bool {
    matches!(lang, "blood" | "python" | "rust" | "go")
}

fn intra_file_callers<'a>(
    sym_id: &str,
    file: &str,
    callers: &'a HashMap<String, Vec<String>>,
    symbols: &HashMap<String, SymbolMeta>,
) -> Vec<&'a str> {
    let Some(sources) = callers.get(sym_id) else {
        return Vec::new();
    };
    sources
        .iter()
        .filter(|src| {
            src.as_str() != sym_id
                && symbols
                    .get(src.as_str())
                    .is_some_and(|meta| meta.file_path == file)
        })
        .map(String::as_str)
        .collect()
}

fn is_test_symbol(
    lang: &str,
    sym_id: &str,
    meta: &SymbolMeta,
    callers: &HashMap<String, Vec<String>>,
    symbols: &HashMap<String, SymbolMeta>,
) -> bool {
    match lang {
        "blood" => meta.kind == "test",
        "python" => {
            matches!(meta.kind.as_str(), "function" | "method")
                && (meta.name == "test" || meta.name.starts_with("test_"))
        }
        "go" => {
            meta.kind == "function"
                && meta.name != "TestMain"
                && (meta.name.starts_with("Test")
                    || meta.name.starts_with("Benchmark")
                    || meta.name.starts_with("Example")
                    || meta.name.starts_with("Fuzz"))
        }
        "rust" => {
            meta.kind == "function"
                && intra_file_callers(sym_id, &meta.file_path, callers, symbols).is_empty()
        }
        _ => false,
    }
}

fn python_has_inherited_test_class(
    file: &str,
    test_syms: &[(&str, &SymbolMeta, usize)],
    symbols_by_file: &HashMap<&str, Vec<&str>>,
    symbols: &HashMap<String, SymbolMeta>,
) -> bool {
    let mut owners: HashSet<&str> = HashSet::new();
    for &(_, meta, _) in test_syms {
        if matches!(meta.kind.as_str(), "function" | "method") {
            if let Some((owner, _)) = meta.qualified_name.rsplit_once('.') {
                let short_owner = owner.rsplit('.').next().unwrap_or(owner);
                owners.insert(owner);
                owners.insert(short_owner);
            }
        }
    }
    if owners.is_empty() {
        return false;
    }
    let Some(file_syms) = symbols_by_file.get(file) else {
        return false;
    };
    for &sym_id in file_syms {
        let Some(meta) = symbols.get(sym_id) else {
            continue;
        };
        if meta.kind != "class" {
            continue;
        }
        let Some((_, rest)) = meta.signature.split_once('(') else {
            continue;
        };
        let Some((bases, _)) = rest.split_once(')') else {
            // Multi-line class header truncated before ')': fail closed so
            // inherited subclasses are never silently skipped.
            return true;
        };
        for token in bases.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.')) {
            if token.is_empty() {
                continue;
            }
            let short = token.rsplit('.').next().unwrap_or(token);
            if owners.contains(token) || owners.contains(short) {
                return true;
            }
        }
    }
    false
}

fn format_test_nodeid(lang: &str, file_path: &str, qualified_name: &str) -> String {
    match lang {
        "python" | "rust" => format!("{file_path}::{}", qualified_name.replace('.', "::")),
        _ => format!("{file_path}::{qualified_name}"),
    }
}

/// Path-based test heuristic for the supported languages. A path under
/// `tests/`, `test/`, `__tests__/`, or `spec/` counts as a test file; paths
/// under fixture directories (`fixtures/`, `fixture/`, `golden/`, `snapshots/`,
/// `testdata/`) do not, unless the file name matches a test-name pattern
/// (`test_*`, `*_test.{rs,go,py}`, `*.test.*`, `*.spec.*`). Rust `#[cfg(test)]`
/// modules inside src files are invisible to this and stay classified as source.
pub(crate) fn is_test_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let file_name = lower.rsplit('/').next().unwrap_or(&lower);
    let has_test_name = file_name.starts_with("test_")
        || file_name.ends_with("_test.py")
        || file_name.ends_with("_test.go")
        || file_name.ends_with("_test.rs")
        || file_name.ends_with("_test.blood")
        || file_name.ends_with("_tests.blood")
        || file_name.contains(".test.")
        || file_name.contains(".spec.");
    let in_fixture_dir = lower.split('/').any(|segment| {
        matches!(
            segment,
            "fixtures" | "fixture" | "golden" | "snapshots" | "testdata"
        )
    });
    if in_fixture_dir {
        return has_test_name;
    }
    let in_test_dir = lower
        .split('/')
        .any(|segment| matches!(segment, "tests" | "test" | "__tests__" | "spec"));
    in_test_dir || has_test_name
}

/// Broader predicate for code that exists to support tests: runnable test files
/// plus anything under a test or fixture directory. `dead_code` uses this so
/// fixture sources (intentionally uncalled) do not surface as dead-code
/// candidates, while `affected` keeps the narrower [`is_test_file`] so fixtures
/// are never reported as runnable tests.
pub(crate) fn is_test_support_file(path: &str) -> bool {
    if is_test_file(path) {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    lower.split('/').any(|segment| {
        matches!(
            segment,
            "tests"
                | "test"
                | "__tests__"
                | "spec"
                | "fixtures"
                | "fixture"
                | "golden"
                | "snapshots"
                | "testdata"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{is_test_file, is_test_support_file};

    #[test]
    fn fixture_paths_are_test_support_but_not_tests() {
        for path in [
            "tests/fixtures/golden/mixed/go/caller.go",
            "tests/fixtures/golden/mixed/src/bin/brigade-code-graph-mcp.rs",
            "pkg/testdata/input.go",
            "src/__tests__/fixtures/blob.ts",
        ] {
            assert!(!is_test_file(path), "{path} should not be a runnable test");
            assert!(is_test_support_file(path), "{path} should be test support");
        }
        assert!(is_test_support_file("tests/incremental.rs"));
        assert!(!is_test_support_file("src/store/sync.rs"));
    }

    #[test]
    fn test_paths_are_detected_per_language() {
        for path in [
            "tests/incremental.rs",
            "pkg/store_test.go",
            "src/__tests__/app.ts",
            "src/app.test.tsx",
            "src/app.spec.js",
            "tests/test_sync.py",
            "pkg/test_helpers.py",
            "app/lib_test.py",
            "src/cart_test.blood",
            "src/cart_tests.blood",
        ] {
            assert!(is_test_file(path), "{path} should be a test file");
        }
    }

    #[test]
    fn source_paths_are_not_tests() {
        for path in [
            "src/store/sync.rs",
            "app/contest.py",
            "src/latest.ts",
            "pkg/attestation.go",
            "tests/fixtures/golden/mixed/src/bin/brigade-code-graph-mcp.rs",
            "tests/fixtures/sample.rs",
            "pkg/testdata/input.go",
            "src/__tests__/fixtures/blob.ts",
        ] {
            assert!(!is_test_file(path), "{path} should not be a test file");
        }
    }

    #[test]
    fn fixture_paths_still_allow_test_named_files() {
        for path in [
            "tests/fixtures/golden/test_sync.py",
            "pkg/testdata/store_test.go",
            "fixtures/app.test.ts",
        ] {
            assert!(is_test_file(path), "{path} should be a test file");
        }
    }
}
