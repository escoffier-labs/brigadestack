//! Pins each language extractor's output to its `EXTRACTOR_FINGERPRINT`.
//!
//! The test indexes a small fixed fixture set per language through the public
//! `index_file` entry point, serializes everything the extractor produces
//! (symbols with ids, signatures, containers and body hashes, imports, calls,
//! module metadata, language labels) in sorted order, and hashes it. The digest
//! is compared with the row checked in at `tests/fixtures/fingerprint/digests.tsv`.
//!
//! If output changes without a fingerprint bump, the test fails: a stale
//! `symbols` table would otherwise keep serving old extractions to users.
//! Regenerate the table with
//! `UPDATE_FINGERPRINT_DIGESTS=1 cargo test --test extractor_fingerprint`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use brigade_code_graph::extractors::{extractor_fingerprint_for, index_file};
use brigade_code_graph::model::{FileGraph, Lang};
use sha2::{Digest, Sha256};

const TABLE_PATH: &str = "tests/fixtures/fingerprint/digests.tsv";
const UPDATE_ENV: &str = "UPDATE_FINGERPRINT_DIGESTS";

/// Fixture files per language, relative to `tests/fixtures`. Rust, Go,
/// TypeScript and Astro use dedicated files under `fingerprint/` because the
/// golden corpus has no classes, methods, receivers or components to pin
/// containers and signatures. Python reuses the recall fixtures.
const LANGUAGES: &[(Lang, &[&str])] = &[
    (
        Lang::Python,
        &[
            "python_recall/pkg/consumer.py",
            "python_recall/pkg/tricky.py",
            "python_ast_recall.py",
        ],
    ),
    (
        Lang::TypeScript,
        &[
            "fingerprint/typescript/service.ts",
            "fingerprint/typescript/service.test.ts",
            "fingerprint/typescript/view.jsx",
        ],
    ),
    (Lang::Astro, &["fingerprint/astro/Page.astro"]),
    (Lang::Rust, &["fingerprint/rust/service.rs"]),
    (Lang::Go, &["fingerprint/go/service.go"]),
    (Lang::Blood, &["fingerprint/blood/service.blood"]),
];

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Deterministic text form of everything an extractor emits for one file.
/// `size` and `modified_at` are excluded: they come from the filesystem, not
/// from extraction.
fn serialize_graph(graph: &FileGraph) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("path\t{}", graph.path));
    lines.push(format!("language\t{}", graph.language));
    lines.push(format!("hash\t{}", graph.hash));
    lines.push(format!("parse_errors\t{}", graph.parse_errors));
    lines.push(format!("exports\t{:?}", graph.exports));
    for symbol in &graph.symbols {
        lines.push(format!(
            "symbol\t{}",
            serde_json::to_string(symbol).unwrap()
        ));
    }
    for import in &graph.imports {
        lines.push(format!("import\t{import:?}"));
    }
    for call in &graph.calls {
        lines.push(format!("call\t{call:?}"));
    }
    for id in &graph.conditional_symbols {
        lines.push(format!("conditional_symbol\t{id}"));
    }
    for assignment in &graph.module_assignments {
        lines.push(format!("module_assignment\t{assignment:?}"));
    }
    lines.sort();
    lines.join("\n")
}

fn digest_for(lang: Lang, files: &[&str]) -> String {
    let root = fixtures_root();
    let mut files: Vec<&str> = files.to_vec();
    files.sort_unstable();
    let mut serialized = String::new();
    for rel in files {
        let graph = index_file(&root, &root.join(rel), lang).unwrap_or_else(|err| {
            panic!("{} fixture {rel} failed to index: {err}", lang.db_label())
        });
        serialized.push_str(&serialize_graph(&graph));
        serialized.push_str("\n--\n");
    }
    let mut hasher = Sha256::new();
    hasher.update(serialized.as_bytes());
    hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn current_rows() -> BTreeMap<&'static str, (String, String)> {
    LANGUAGES
        .iter()
        .map(|(lang, files)| {
            (
                lang.db_label(),
                (
                    extractor_fingerprint_for(*lang).to_string(),
                    digest_for(*lang, files),
                ),
            )
        })
        .collect()
}

fn parse_table(text: &str) -> BTreeMap<String, (String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 3, "expected 3 TSV fields in {line:?}");
            (
                fields[0].to_string(),
                (fields[1].to_string(), fields[2].to_string()),
            )
        })
        .collect()
}

fn render_table(rows: &BTreeMap<&'static str, (String, String)>) -> String {
    let mut out = String::from(
        "# <lang>\t<EXTRACTOR_FINGERPRINT>\t<sha256 of fixture extraction output>\n\
         # Regenerate: UPDATE_FINGERPRINT_DIGESTS=1 cargo test --test extractor_fingerprint\n",
    );
    for (lang, (fingerprint, digest)) in rows {
        let _ = writeln!(out, "{lang}\t{fingerprint}\t{digest}");
    }
    out
}

#[test]
fn extractor_output_digests_match_fingerprints() {
    let table_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(TABLE_PATH);
    let rows = current_rows();

    if std::env::var_os(UPDATE_ENV).is_some_and(|value| value == "1") {
        fs::write(&table_path, render_table(&rows)).unwrap();
        return;
    }

    let regenerate =
        format!("regenerate with {UPDATE_ENV}=1 cargo test --test extractor_fingerprint");
    let recorded = parse_table(&fs::read_to_string(&table_path).unwrap_or_default());
    let mut failures: Vec<String> = Vec::new();

    for (lang, (fingerprint, digest)) in &rows {
        match recorded.get(*lang) {
            None => failures.push(format!("{lang} has no row in {TABLE_PATH}; {regenerate}")),
            Some((recorded_fp, _)) if recorded_fp != fingerprint => failures.push(
                format!(
                    "{lang} fingerprint is {fingerprint} but {TABLE_PATH} records {recorded_fp}; {regenerate}"
                ),
            ),
            Some((_, recorded_digest)) if recorded_digest != digest => failures.push(format!(
                "{lang} extractor output changed; bump {lang}::EXTRACTOR_FINGERPRINT in src/extractors/{lang}.rs, then {regenerate}"
            )),
            Some(_) => {}
        }
    }

    assert!(failures.is_empty(), "\n{}\n", failures.join("\n"));
}
