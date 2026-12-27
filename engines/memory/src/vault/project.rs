//! One-way, transaction-backed projection of canonical memory into Obsidian
//! (`src/brigade/obsidian_vault.py`).

use crate::frontmatter::{Frontmatter, Lit, Value as FmValue};
use crate::identity::{card_identity, valid_card_id};
use crate::operations::{
    INVENTORY_MAX_LIMIT, InventoryOptions, inventory_payload, topology_payload,
};
use crate::pyjson::{self, Style};
use crate::vault::fs as vfs;
use crate::vault::kernel::{self, MutationKind, MutationSpec};
use crate::vault::redact::{Redactor, redact_projection_text};
use crate::{Error, Result, fsio, pytime};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const PROJECTOR: &str = "obsidian-vault";
pub const PROJECTION_FOLDER: &str = "Brigade Memory";
pub const PROJECTION_MARKER: &str = ".brigade-memory-projection.json";
pub const DEFAULT_MAX_RELATED: usize = 12;
pub const CANVAS_COLUMNS: usize = 24;
const REFERENCE_WEIGHT: i64 = 1_000;
const CANVAS_COLUMN_WIDTH: usize = 260;
const CANVAS_ROW_HEIGHT: usize = 140;
pub const LEDGER_DIR: &str = ".brigade/memory-vault";
pub const LEDGER_SCHEMA: &str = "brigade.obsidian-vault.ledger.v1";
pub const RECEIPT_SCHEMA: &str = "brigade.obsidian-vault.receipt.v1";

static SAFE_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[\\/:*?"<>|\[\]]+"#).expect("static regex"));
static PLAIN_YAML_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./-]+$").expect("static regex"));

#[derive(Clone, Debug)]
struct NoteRecord {
    id: String,
    aliases: Vec<String>,
    item: Value,
    title: String,
    body: String,
    references: Vec<String>,
    path: String,
    link_path: String,
}

/// Dual-read lookup index that neutralizes ambiguous keys claimed by two different records.
#[derive(Default)]
struct IdentityIndex {
    entries: HashMap<String, Option<usize>>,
}

impl IdentityIndex {
    fn claim(&mut self, key: &str, record_idx: usize) {
        if key.is_empty() {
            return;
        }
        match self.entries.get(key) {
            None => {
                self.entries.insert(key.to_string(), Some(record_idx));
            }
            Some(Some(existing)) if *existing == record_idx => {}
            Some(_) => {
                self.entries.insert(key.to_string(), None);
            }
        }
    }

    fn get(&self, key: &str) -> Option<usize> {
        self.entries.get(key).copied().flatten()
    }
}

/// Project canonical memory one-way into `<vault>/Brigade Memory`.
pub fn project_payload(
    target: &Path,
    vault: &Path,
    max_related: i64,
    redactor: Redactor<'_>,
) -> Result<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let vault_resolved = fsio::resolve(&fsio::expand_user(vault));
    if !target_resolved.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target_resolved.display()
        )));
    }
    if !vault_resolved.is_dir() {
        return Err(Error::Invalid(format!(
            "--vault is not a directory: {}",
            vault_resolved.display()
        )));
    }
    if max_related < 1 {
        return Err(Error::Invalid(format!(
            "--max-related must be at least 1, got {max_related}"
        )));
    }
    let max_rel = max_related as usize;
    let root = vault_resolved.join(PROJECTION_FOLDER);
    let ledger_path = ledger_path_for(&target_resolved, &vault_resolved);
    let ledger = read_ledger(&ledger_path);
    let prior_files = ledger_files(&ledger);

    let mut desired = render_projection(&target_resolved, &root, &prior_files, max_rel, redactor)?;
    let marker_json = pyjson::dumps(&json!({"version": 1, "writer": PROJECTOR}), Style::Indent2);
    desired.insert(
        PROJECTION_MARKER.to_string(),
        format!("{marker_json}\n").into_bytes(),
    );

    let mut drift = compute_drift(Some(&root), &prior_files);
    let mut mutations: Vec<MutationSpec> = Vec::new();
    let mut actual_files: BTreeMap<String, String> = prior_files.clone();

    for (orig_relative, content) in &desired {
        let mut relative = orig_relative.clone();
        let mut current = root.join(&relative);
        let mut expected = prior_files.get(&relative).cloned();
        let mut live = file_digest(&current);
        let desired_digest = kernel::content_digest(Some(content));

        if is_nonregular_destination(&current) {
            drift.push(if expected.is_some() {
                relative.clone()
            } else {
                format!("untracked:{relative}")
            });
            let conflict = conflict_destination(&relative, &root, &prior_files);
            current = root.join(&conflict);
            relative = conflict;
            live = file_digest(&current);
            expected = prior_files.get(&relative).cloned();
        }
        if expected.is_none() && live != kernel::ABSENT {
            let conflict = conflict_destination(&relative, &root, &prior_files);
            current = root.join(&conflict);
            relative = conflict;
            live = file_digest(&current);
            expected = prior_files.get(&relative).cloned();
        }
        if let Some(ref exp) = expected {
            if live != *exp {
                drift.push(relative.clone());
                let conflict = conflict_destination(&relative, &root, &prior_files);
                current = root.join(&conflict);
                relative = conflict;
                live = file_digest(&current);
                expected = prior_files.get(&relative).cloned();
            }
        }
        if expected.as_deref() == Some(desired_digest.as_str()) && live == desired_digest {
            actual_files.insert(relative, desired_digest);
            continue;
        }
        let expected_before = expected.unwrap_or_else(|| live.clone());
        if live != expected_before {
            drift.push(relative);
            continue;
        }
        let kind = if live == kernel::ABSENT {
            MutationKind::Create
        } else {
            MutationKind::Replace
        };
        mutations.push(MutationSpec {
            destination: current,
            display_path: format!("vault/{PROJECTION_FOLDER}/{relative}"),
            mutation: kind,
            expected_before: live,
            desired_after: desired_digest.clone(),
            staged_bytes: Some(content.clone()),
            mode: Some(0o644),
            propagate_error: false,
            containment_root: None,
        });
        actual_files.insert(relative, desired_digest);
    }

    let drift_set_snapshot: HashSet<String> = drift.iter().cloned().collect();
    for (relative, expected) in &prior_files {
        if desired.contains_key(relative)
            || drift_set_snapshot.contains(relative)
            || relative.contains(".conflict-")
        {
            continue;
        }
        let current = root.join(relative);
        if file_digest(&current) != *expected {
            drift.push(relative.clone());
            continue;
        }
        mutations.push(MutationSpec {
            destination: current,
            display_path: format!("vault/{PROJECTION_FOLDER}/{relative}"),
            mutation: MutationKind::Remove,
            expected_before: expected.clone(),
            desired_after: kernel::ABSENT.to_string(),
            staged_bytes: None,
            mode: None,
            propagate_error: false,
            containment_root: None,
        });
        actual_files.remove(relative);
    }

    let drift: Vec<String> = drift
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let unchanged = desired
        .iter()
        .filter(|(rel, content)| {
            prior_files.get(*rel).map(String::as_str)
                == Some(kernel::content_digest(Some(content)).as_str())
        })
        .count();

    if mutations.is_empty() {
        return Ok(json!({
            "schema": RECEIPT_SCHEMA,
            "written": 0,
            "unchanged": unchanged,
            "drift": drift,
            "receipt": {
                "terminal_state": "unchanged",
                "mutation_counts": {"total": 0, "create": 0, "replace": 0, "remove": 0},
            },
        }));
    }

    let mut desired_text_map = serde_json::Map::new();
    for (k, v) in &desired {
        desired_text_map.insert(
            k.clone(),
            Value::String(String::from_utf8_lossy(v).into_owned()),
        );
    }
    let source_digest =
        vfs::sha256_hex(pyjson::dumps(&Value::Object(desired_text_map), Style::Default).as_bytes());
    let suffix = &vfs::random_uuid_hex()?[..12];
    let operation_id = format!("obsidian-vault-{}-{suffix}", &source_digest[..16]);
    let completed_at = pytime::utc_now_iso_z();
    let ledger_receipt = json!({
        "operation_id": operation_id,
        "terminal_state": "committed",
        "completed_at": completed_at,
    });
    let receipt_seed = json!({
        "schema": LEDGER_SCHEMA,
        "projection_root": root.to_string_lossy().as_ref(),
        "files": actual_files,
        "receipt": ledger_receipt,
    });
    let receipt_bytes = format!("{}\n", pyjson::dumps(&receipt_seed, Style::Indent2)).into_bytes();
    let ledger_live = file_digest(&ledger_path);
    mutations.push(MutationSpec {
        destination: ledger_path,
        display_path: ".brigade/memory-vault/ledger.json".to_string(),
        mutation: if ledger_live == kernel::ABSENT {
            MutationKind::Create
        } else {
            MutationKind::Replace
        },
        expected_before: ledger_live,
        desired_after: kernel::content_digest(Some(&receipt_bytes)),
        staged_bytes: Some(receipt_bytes),
        mode: Some(0o600),
        propagate_error: false,
        containment_root: None,
    });

    let plan = match kernel::build_plan(
        operation_id,
        PROJECTOR.to_string(),
        source_digest,
        mutations,
        &target_resolved,
    ) {
        Ok(p) => p,
        Err(exc) => {
            return Ok(json!({
                "schema": RECEIPT_SCHEMA,
                "written": 0,
                "unchanged": unchanged,
                "drift": drift,
                "receipt": {
                    "terminal_state": "failed",
                    "diagnostic": exc.diagnostic,
                    "mutation_counts": {"total": 0},
                },
            }));
        }
    };

    let mut receipt = match kernel::execute(&plan, &target_resolved) {
        Ok(r) => r.to_json(),
        Err(exc) => {
            return Ok(json!({
                "schema": RECEIPT_SCHEMA,
                "written": 0,
                "unchanged": unchanged,
                "drift": drift,
                "receipt": {
                    "terminal_state": "failed",
                    "diagnostic": exc.diagnostic,
                    "mutation_counts": {"total": 0},
                },
            }));
        }
    };

    let committed = receipt.get("terminal_state").and_then(Value::as_str) == Some("committed");
    if committed {
        if let Some(obj) = receipt.as_object_mut() {
            obj.insert("completed_at".into(), json!(completed_at));
        }
    }
    let written = if committed {
        receipt
            .get("destinations")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|item| item.get("mutation").and_then(Value::as_str) != Some("remove"))
                    .count()
            })
            .unwrap_or(0)
    } else {
        0
    };

    Ok(json!({
        "schema": RECEIPT_SCHEMA,
        "written": written,
        "unchanged": unchanged,
        "drift": drift,
        "receipt": receipt,
    }))
}

pub fn format_project_text(payload: &Value) -> String {
    let written = payload.get("written").and_then(Value::as_u64).unwrap_or(0);
    let unchanged = payload
        .get("unchanged")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let drift_len = payload
        .get("drift")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    format!("memory vault projection: written={written} unchanged={unchanged} drift={drift_len}")
}

/// Return public, untrusted-data-safe status for the topology contract.
pub fn status_payload(target: &Path) -> Option<Value> {
    let target_resolved = fsio::resolve(&fsio::expand_user(target));
    let ledger_root = target_resolved.join(LEDGER_DIR);
    if !ledger_root.is_dir() {
        return None;
    }
    let mut latest: Option<(u128, PathBuf, Value)> = None;
    for entry in fs::read_dir(&ledger_root).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let payload = read_ledger(&path);
        if payload.is_null() {
            continue;
        }
        let mtime_ns = fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if latest.as_ref().is_none_or(|(best, _, _)| mtime_ns >= *best) {
            latest = Some((mtime_ns, path, payload));
        }
    }
    let (_, latest_path, ledger) = latest?;
    let root = ledger
        .get("projection_root")
        .and_then(Value::as_str)
        .map(PathBuf::from);
    let drift = compute_drift(root.as_deref(), &ledger_files(&ledger));
    let receipt = ledger.get("receipt").and_then(Value::as_object);
    let latest_run = receipt.map(|r| {
        json!({
            "run_id": r.get("operation_id").cloned().unwrap_or(Value::Null),
            "status": r.get("terminal_state").cloned().unwrap_or(Value::Null),
            "completed_at": r.get("completed_at").cloned().unwrap_or(Value::Null),
        })
    });
    Some(json!({
        "status": if drift.is_empty() { "ok" } else { "warn" },
        "owner": "brigade",
        "path": "redacted:operator-vault",
        "drift_count": drift.len(),
        "latest_run": latest_run,
        "ledger": latest_path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
    }))
}

fn render_projection(
    target: &Path,
    root: &Path,
    prior_files: &BTreeMap<String, String>,
    max_related: usize,
    redactor: Redactor<'_>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let inventory = collect_inventory(target)?;
    let mut records: Vec<NoteRecord> = inventory
        .into_iter()
        .map(|item| build_record(target, item))
        .collect::<Result<Vec<_>>>()?;

    assign_paths(&mut records, redactor);
    assign_link_paths(&mut records, root, prior_files);
    let links = compute_relationships(&records, max_related);

    let mut rendered: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (idx, record) in records.iter().enumerate() {
        let related: Vec<&NoteRecord> = links[idx].iter().map(|&j| &records[j]).collect();
        rendered.insert(record.path.clone(), render_note(record, &related, redactor));
    }

    let cat_groups = group_records(&records, "category");
    render_maps(
        &mut rendered,
        "category",
        "Categories",
        &cat_groups,
        records.len(),
        redactor,
    );
    let harness_groups = group_records(&records, "source_harness");
    render_maps(
        &mut rendered,
        "harness",
        "Harnesses",
        &harness_groups,
        records.len(),
        redactor,
    );
    rendered.insert(
        "Brigade Memory.canvas".to_string(),
        render_canvas(target, &records, &links, redactor)?,
    );
    Ok(rendered)
}

fn collect_inventory(target: &Path) -> Result<Vec<Value>> {
    let mut offset = 0i64;
    let mut items = Vec::new();
    loop {
        let opts = InventoryOptions {
            offset,
            limit: INVENTORY_MAX_LIMIT as i64,
            ..Default::default()
        };
        let page = inventory_payload(target, &opts)?;
        if let Some(batch) = page.get("items").and_then(Value::as_array) {
            for item in batch {
                if item.is_object() {
                    items.push(item.clone());
                }
            }
        }
        let has_more = page
            .get("pagination")
            .and_then(|p| p.get("has_more"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_more {
            return Ok(items);
        }
        offset = page
            .get("pagination")
            .and_then(|p| p.get("next_offset"))
            .and_then(Value::as_i64)
            .unwrap_or(offset + INVENTORY_MAX_LIMIT as i64);
    }
}

fn build_record(target: &Path, item: Value) -> Result<NoteRecord> {
    let rel = item
        .get("canonical_path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let path = target.join(&rel);
    let raw = fs::read(&path)?;
    let text = fsio::decode_replace(&raw);
    let frontmatter = Frontmatter::parse(&text);
    let (stable_id, aliases) = if item.get("store_type").and_then(Value::as_str) == Some("card") {
        let ident = card_identity(&frontmatter, &rel);
        (ident.card_id, ident.aliases)
    } else {
        (
            item.get("id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            Vec::new(),
        )
    };
    let mut title = item
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut body = without_frontmatter(&text).to_string();
    let (heading, remainder) = leading_heading(&body);
    let fm_title_empty = frontmatter
        .str("title")
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if !heading.is_empty() && fm_title_empty {
        title = heading;
        body = remainder;
    } else if !heading.is_empty() && heading.to_lowercase() == title.to_lowercase() {
        body = remainder;
    }
    let references = extract_references(&frontmatter);
    Ok(NoteRecord {
        id: stable_id,
        aliases,
        item,
        title,
        body,
        references,
        path: String::new(),
        link_path: String::new(),
    })
}

fn leading_heading(body: &str) -> (String, String) {
    let lines: Vec<&str> = body.split('\n').collect();
    for (index, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix("# ") else {
            return (String::new(), body.to_string());
        };
        let remainder = lines[index + 1..].join("\n");
        return (
            rest.trim().to_string(),
            remainder.trim_start_matches('\n').to_string(),
        );
    }
    (String::new(), body.to_string())
}

fn assign_paths(records: &mut [NoteRecord], redactor: Redactor<'_>) {
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|&a, &b| {
        let sa = records[a]
            .item
            .get("store_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let sb = records[b]
            .item
            .get("store_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        sa.cmp(sb)
            .then_with(|| records[a].title.cmp(&records[b].title))
            .then_with(|| records[a].id.cmp(&records[b].id))
    });
    let mut used: HashSet<String> = HashSet::new();
    for idx in order {
        let store_type = records[idx]
            .item
            .get("store_type")
            .and_then(Value::as_str)
            .unwrap_or("card");
        let folder = match store_type {
            "card" => "Cards",
            "rule" => "Rules",
            "tools" => "Tools",
            "user" => "User",
            "learning" => "Learnings",
            _ => "Cards",
        };
        let base = safe_name(&records[idx].title, redactor);
        let mut candidate = format!("{folder}/{base}.md");
        if used.contains(&candidate.to_lowercase()) {
            let short = &vfs::sha256_hex(records[idx].id.as_bytes())[..8];
            candidate = format!("{folder}/{base}-{short}.md");
        }
        used.insert(candidate.to_lowercase());
        records[idx].path = candidate;
    }
}

fn assign_link_paths(
    records: &mut [NoteRecord],
    root: &Path,
    prior_files: &BTreeMap<String, String>,
) {
    for record in records.iter_mut() {
        let expected = prior_files.get(&record.path);
        let live = file_digest(&root.join(&record.path));
        if (expected.is_none() && live != kernel::ABSENT)
            || (expected.is_some() && expected.map(String::as_str) != Some(live.as_str()))
        {
            record.link_path = conflict_destination(&record.path, root, prior_files);
        } else {
            record.link_path = record.path.clone();
        }
    }
}

fn compute_relationships(records: &[NoteRecord], max_related: usize) -> Vec<Vec<usize>> {
    let mut by_source = IdentityIndex::default();
    for (idx, record) in records.iter().enumerate() {
        if let Some(cp) = record.item.get("canonical_path").and_then(Value::as_str) {
            by_source.claim(cp, idx);
        }
    }
    for (idx, record) in records.iter().enumerate() {
        by_source.claim(&record.id, idx);
        for alias in &record.aliases {
            by_source.claim(alias, idx);
        }
    }

    let tags_per_record: Vec<HashSet<String>> = records
        .iter()
        .map(|r| {
            r.item
                .get("tags")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|t| t.to_lowercase())
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();

    let mut result = vec![Vec::new(); records.len()];
    for (idx, record) in records.iter().enumerate() {
        let mut scored: HashMap<usize, i64> = HashMap::new();
        let category = record
            .item
            .get("category")
            .and_then(Value::as_str)
            .unwrap_or("");
        for (other_idx, other) in records.iter().enumerate() {
            if other_idx == idx {
                continue;
            }
            let shared = tags_per_record[idx]
                .intersection(&tags_per_record[other_idx])
                .count() as i64;
            let other_cat = other
                .item
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("");
            let same_category = !category.is_empty() && category == other_cat;
            if shared == 0 && !same_category {
                continue;
            }
            scored.insert(other_idx, shared * 2 + i64::from(same_category));
        }
        for reference in &record.references {
            if let Some(target_idx) = by_source.get(reference) {
                if target_idx != idx {
                    scored.insert(target_idx, REFERENCE_WEIGHT);
                }
            }
        }
        let mut ranked: Vec<(i64, usize)> = scored.into_iter().map(|(i, s)| (s, i)).collect();
        ranked.sort_by(|&(sa, ia), &(sb, ib)| {
            sb.cmp(&sa)
                .then_with(|| records[ia].title.cmp(&records[ib].title))
                .then_with(|| records[ia].id.cmp(&records[ib].id))
        });
        let mut kept: Vec<usize> = ranked
            .into_iter()
            .take(max_related)
            .map(|(_, i)| i)
            .collect();
        kept.sort_by(|&a, &b| {
            records[a]
                .title
                .cmp(&records[b].title)
                .then_with(|| records[a].id.cmp(&records[b].id))
        });
        result[idx] = kept;
    }
    result
}

fn render_note(record: &NoteRecord, related: &[&NoteRecord], redactor: Redactor<'_>) -> Vec<u8> {
    let item = &record.item;
    let fresh_until = item
        .get("fresh_until")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let care_state = item
        .get("freshness")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("missing");
    let source_harness = item
        .get("source_harness")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let category = item
        .get("category")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("uncategorized");
    let review_state = item
        .get("review_state")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("missing");
    let store_type = item
        .get("store_type")
        .and_then(Value::as_str)
        .unwrap_or("card");
    let canonical_path = item
        .get("canonical_path")
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut raw_tags: Vec<String> = item
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    raw_tags.push(format!("care/{care_state}"));
    raw_tags.push(format!("harness/{source_harness}"));
    if let Some(fu) = fresh_until {
        raw_tags.push(format!("freshness/{fu}"));
    }
    let mut tags = Vec::new();
    let mut seen_tags = HashSet::new();
    for tag in raw_tags {
        let cleaned = redacted_scalar(&tag, redactor);
        if !cleaned.is_empty() && seen_tags.insert(cleaned.clone()) {
            tags.push(cleaned);
        }
    }

    let freshness_date = match fresh_until {
        Some(fu) => yaml_value(fu, redactor),
        None => "null".to_string(),
    };

    let mut lines = vec![
        "---".to_string(),
        "generated: true".to_string(),
        format!("canonical_id: {}", yaml_value(&record.id, redactor)),
        format!("canonical_path: {}", yaml_value(canonical_path, redactor)),
        format!("title: {}", yaml_value(&record.title, redactor)),
        format!("store_type: {}", yaml_value(store_type, redactor)),
        format!("category: {}", yaml_value(category, redactor)),
        format!("care_state: {}", yaml_value(care_state, redactor)),
        format!("freshness: {}", yaml_value(care_state, redactor)),
        format!("freshness_date: {freshness_date}"),
        format!("review_state: {}", yaml_value(review_state, redactor)),
        format!("source_harness: {}", yaml_value(source_harness, redactor)),
        "tags:".to_string(),
    ];
    for tag in &tags {
        lines.push(format!("  - {}", yaml_value(tag, redactor)));
    }
    if !record.aliases.is_empty() {
        lines.push("aliases:".to_string());
        for alias in &record.aliases {
            lines.push(format!("  - {}", yaml_value(alias, redactor)));
        }
    }
    lines.push("---".to_string());
    lines.push(String::new());
    lines.push(format!("# {}", redacted_scalar(&record.title, redactor)));
    lines.push(String::new());
    lines.push(redact_projection_text(&record.body, redactor));

    if !related.is_empty() {
        lines.push(String::new());
        lines.push("## Related".to_string());
        lines.push(String::new());
        for other in related {
            lines.push(format!("- {}", wikilink(other, redactor)));
        }
    }
    let joined = lines.join("\n");
    format!("{}\n", joined.trim_end()).into_bytes()
}

fn group_records<'a>(
    records: &'a [NoteRecord],
    field: &str,
) -> BTreeMap<String, Vec<&'a NoteRecord>> {
    let mut groups: BTreeMap<String, Vec<&'a NoteRecord>> = BTreeMap::new();
    for record in records {
        let value = record
            .item
            .get(field)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("uncategorized")
            .to_string();
        groups.entry(value).or_default().push(record);
    }
    for members in groups.values_mut() {
        members.sort_by(|a, b| a.title.cmp(&b.title).then_with(|| a.id.cmp(&b.id)));
    }
    groups
}

fn render_maps(
    rendered: &mut BTreeMap<String, Vec<u8>>,
    kind: &str,
    folder: &str,
    groups: &BTreeMap<String, Vec<&NoteRecord>>,
    total: usize,
    redactor: Redactor<'_>,
) {
    let mut used: HashSet<String> = HashSet::new();
    for (name, members) in groups {
        if members.len() >= total {
            continue;
        }
        let stem = unique_map_stem(name, &mut used, redactor);
        let mut title_kind = kind.to_string();
        if let Some(first) = title_kind.get_mut(0..1) {
            first.make_ascii_uppercase();
        }
        let mut lines = vec![
            "---".to_string(),
            "generated: true".to_string(),
            format!("map_kind: {}", yaml_value(kind, redactor)),
            format!("map_value: {}", yaml_value(name, redactor)),
            "---".to_string(),
            String::new(),
            format!("# {title_kind}: {}", redacted_scalar(name, redactor)),
            String::new(),
        ];
        for member in members {
            lines.push(format!("- {}", wikilink(member, redactor)));
        }
        lines.push(String::new());
        rendered.insert(
            format!("Maps/{folder}/{stem}.md"),
            lines.join("\n").into_bytes(),
        );
    }
}

fn unique_map_stem(name: &str, used: &mut HashSet<String>, redactor: Redactor<'_>) -> String {
    let base = safe_name(name, redactor);
    let mut candidate = base.clone();
    let mut attempt = 1usize;
    let hash = vfs::sha256_hex(name.as_bytes());
    while used.contains(&candidate.to_lowercase()) {
        let suffix = if attempt == 1 {
            hash[..8].to_string()
        } else {
            format!("{}-{attempt}", &hash[..8])
        };
        candidate = format!("{base}-{suffix}");
        attempt += 1;
    }
    used.insert(candidate.to_lowercase());
    candidate
}

fn render_canvas(
    target: &Path,
    records: &[NoteRecord],
    links: &[Vec<usize>],
    redactor: Redactor<'_>,
) -> Result<Vec<u8>> {
    let topology = topology_payload(target)?;
    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|&a, &b| records[a].id.cmp(&records[b].id));

    let mut nodes: Vec<Value> = Vec::new();
    let mut node_ids: HashMap<String, String> = HashMap::new();
    for (index, &rec_idx) in order.iter().enumerate() {
        let record = &records[rec_idx];
        let node_id = format!("card-{}", &vfs::sha256_hex(record.id.as_bytes())[..16]);
        node_ids.insert(record.id.clone(), node_id.clone());
        nodes.push(json!({
            "id": node_id,
            "type": "text",
            "text": redacted_scalar(&record.title, redactor),
            "x": (index % CANVAS_COLUMNS) * CANVAS_COLUMN_WIDTH,
            "y": (index / CANVAS_COLUMNS) * CANVAS_ROW_HEIGHT,
            "width": 220,
            "height": 80,
        }));
    }

    let topology_row = order.len().div_ceil(CANVAS_COLUMNS) * CANVAS_ROW_HEIGHT + 180;

    let mut edges: Vec<Value> = Vec::new();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    for (idx, record) in records.iter().enumerate() {
        for &other_idx in &links[idx] {
            let other = &records[other_idx];
            let pair = if record.id <= other.id {
                (record.id.clone(), other.id.clone())
            } else {
                (other.id.clone(), record.id.clone())
            };
            if !seen_pairs.insert(pair.clone()) {
                continue;
            }
            let combined = format!("{}:{}", pair.0, pair.1);
            edges.push(json!({
                "id": format!("edge-{}", &vfs::sha256_hex(combined.as_bytes())[..16]),
                "fromNode": node_ids.get(&pair.0).cloned().unwrap_or_default(),
                "toNode": node_ids.get(&pair.1).cloned().unwrap_or_default(),
            }));
        }
    }

    let mut topo_nodes: Vec<&Value> = topology
        .get("nodes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|n| {
                    n.is_object()
                        && n.get("id").and_then(Value::as_str) != Some("derived:obsidian_vault")
                })
                .collect()
        })
        .unwrap_or_default();
    topo_nodes.sort_by_key(|n| n.get("id").and_then(Value::as_str).unwrap_or(""));

    let mut topology_ids: HashMap<String, String> = HashMap::new();
    for (index, node) in topo_nodes.into_iter().enumerate() {
        let original_id = node.get("id").and_then(Value::as_str).unwrap_or("");
        let canvas_id = format!("topology:{original_id}");
        topology_ids.insert(original_id.to_string(), canvas_id.clone());
        let label = node
            .get("label")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(original_id);
        nodes.push(json!({
            "id": canvas_id,
            "type": "text",
            "text": redacted_scalar(label, redactor),
            "x": (index % CANVAS_COLUMNS) * CANVAS_COLUMN_WIDTH,
            "y": topology_row + (index / CANVAS_COLUMNS) * CANVAS_ROW_HEIGHT,
            "width": 220,
            "height": 80,
        }));
    }

    let mut topo_edges: Vec<&Value> = topology
        .get("edges")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter(|e| e.is_object()).collect())
        .unwrap_or_default();
    topo_edges.sort_by_key(|e| e.get("id").and_then(Value::as_str).unwrap_or(""));
    for edge in topo_edges {
        let frm = edge
            .get("from")
            .and_then(Value::as_str)
            .and_then(|id| topology_ids.get(id));
        let to = edge
            .get("to")
            .and_then(Value::as_str)
            .and_then(|id| topology_ids.get(id));
        if let (Some(f), Some(t)) = (frm, to) {
            let eid = edge.get("id").and_then(Value::as_str).unwrap_or("");
            edges.push(json!({
                "id": format!("topology:{eid}"),
                "fromNode": f,
                "toNode": t,
            }));
        }
    }

    let canvas = json!({
        "brigade_generated": true,
        "nodes": nodes,
        "edges": edges,
    });
    Ok(format!("{}\n", pyjson::dumps(&canvas, Style::Indent2)).into_bytes())
}

fn wikilink(record: &NoteRecord, redactor: Redactor<'_>) -> String {
    let path = if record.link_path.is_empty() {
        &record.path
    } else {
        &record.link_path
    };
    let target = path.strip_suffix(".md").unwrap_or(path);
    format!(
        "[[{}|{}]]",
        escape_wikilink(target, redactor),
        escape_wikilink(&record.title, redactor)
    )
}

fn escape_wikilink(value: &str, redactor: Redactor<'_>) -> String {
    redacted_scalar(value, redactor)
        .replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('|', "\\|")
}

fn extract_references(frontmatter: &Frontmatter) -> Vec<String> {
    let mut raw_strings: Vec<String> = Vec::new();
    for key in ["references", "refs", "related", "links"] {
        match frontmatter.get(key) {
            Some(FmValue::Str(s)) => raw_strings.push(s.clone()),
            Some(FmValue::Lit(Lit::Str(s))) => raw_strings.push(s.text.clone()),
            Some(FmValue::Lit(Lit::List(items))) => {
                for item in items {
                    if let Lit::Str(s) = item {
                        raw_strings.push(s.text.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for value in raw_strings {
        let candidate = value.trim().replace('\\', "/");
        if candidate.is_empty()
            || candidate.starts_with('/')
            || candidate.starts_with('~')
            || candidate.starts_with("..")
        {
            continue;
        }
        let key = valid_card_id(&candidate).unwrap_or(candidate);
        if !found.contains(&key) {
            found.push(key);
        }
    }
    found
}

fn without_frontmatter(text: &str) -> &str {
    let Some(rest) = text.strip_prefix("---\n") else {
        return text;
    };
    let mut offset = 0;
    for chunk in rest.split_inclusive('\n') {
        if chunk.trim() == "---" {
            return &rest[offset + chunk.len()..];
        }
        offset += chunk.len();
    }
    if rest[offset..].trim() == "---" {
        return "";
    }
    text
}

fn ledger_path_for(target: &Path, vault: &Path) -> PathBuf {
    let hash = vfs::sha256_hex(vault.to_string_lossy().as_bytes());
    target
        .join(LEDGER_DIR)
        .join(format!("{}.json", &hash[..24]))
}

fn read_ledger(path: &Path) -> Value {
    let Ok(text) = fs::read_to_string(path) else {
        return Value::Null;
    };
    let Ok(payload) = serde_json::from_str::<Value>(&text) else {
        return Value::Null;
    };
    if payload.get("schema").and_then(Value::as_str) == Some(LEDGER_SCHEMA) {
        payload
    } else {
        Value::Null
    }
}

fn ledger_files(ledger: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = ledger.get("files").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

fn compute_drift(root: Option<&Path>, expected: &BTreeMap<String, String>) -> Vec<String> {
    let Some(root) = root else {
        return vec!["ledger-invalid".to_string()];
    };
    let mut drift: Vec<String> = expected
        .iter()
        .filter(|(rel, digest)| file_digest(&root.join(rel)) != **digest)
        .map(|(rel, _)| rel.clone())
        .collect();
    if root.is_dir() {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    stack.push(path);
                } else if ft.is_file() {
                    if let Some(rel) = fsio::posix_relative(&path, root) {
                        if !expected.contains_key(&rel) {
                            drift.push(format!("untracked:{rel}"));
                        }
                    }
                }
            }
        }
    }
    drift
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn file_digest(path: &Path) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return kernel::ABSENT.to_string();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return kernel::ABSENT.to_string();
    }
    match fs::read(path) {
        Ok(bytes) => kernel::content_digest(Some(&bytes)),
        Err(_) => kernel::ABSENT.to_string(),
    }
}

fn exists_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn is_nonregular_destination(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_symlink() || !meta.is_file(),
        Err(_) => false,
    }
}

fn conflict_destination(
    relative: &str,
    root: &Path,
    prior_files: &BTreeMap<String, String>,
) -> String {
    let digest = vfs::sha256_hex(relative.as_bytes());
    let mut attempt = 1usize;
    loop {
        let candidate = conflict_path(relative, &digest, attempt);
        let expected = prior_files.get(&candidate);
        let live = file_digest(&root.join(&candidate));
        if (expected.is_none() && !exists_or_symlink(&root.join(&candidate)))
            || (expected.is_some() && expected.map(String::as_str) == Some(live.as_str()))
        {
            return candidate;
        }
        attempt += 1;
    }
}

fn conflict_path(relative: &str, digest: &str, attempt: usize) -> String {
    let path = Path::new(relative);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let suffix_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{e}"))
        .unwrap_or_default();
    let suffix = if attempt == 1 {
        digest[..8].to_string()
    } else {
        format!("{}-{attempt}", &digest[..8])
    };
    let name = format!("{stem}.conflict-{suffix}{suffix_ext}");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let p = parent.to_string_lossy().replace('\\', "/");
            format!("{p}/{name}")
        }
        _ => name,
    }
}

fn safe_name(value: &str, redactor: Redactor<'_>) -> String {
    let scalar = redacted_scalar(value, redactor);
    let replaced = SAFE_NAME_RE.replace_all(&scalar, "-");
    let cleaned = replaced.trim_matches(|c| c == ' ' || c == '.');
    if cleaned.is_empty() {
        "untitled".to_string()
    } else {
        cleaned.to_string()
    }
}

fn redacted_scalar(value: &str, redactor: Redactor<'_>) -> String {
    redact_projection_text(value, redactor)
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn yaml_value(value: &str, redactor: Redactor<'_>) -> String {
    let text = redacted_scalar(value, redactor);
    if PLAIN_YAML_RE.is_match(&text) {
        text
    } else {
        pyjson::quote(&text)
    }
}
