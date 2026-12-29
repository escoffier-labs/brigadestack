use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::archive::{
    chmod_private_file, ensure_private_dir, open_migrated, open_readonly,
    open_readonly_with_deadline,
};
use crate::diff::{compute_ledger_diff, open_ledger_file_readonly};
use crate::discover::discover_sources;
use crate::doctor::{DoctorOpts, run_doctor};
use crate::evidence::{
    EvidenceOpts, build_evidence_outbound, finalize_evidence_response, list_evidence_bundles,
    regenerate_evidence_bundle, render_evidence_list_text, render_evidence_markdown,
    save_evidence_outbound, write_evidence_json,
};
use crate::export_md::export_markdown;
use crate::ingest::{import_adapter_file_progress, import_adapter_reader_progress};
use crate::maintenance::{
    compact_archive, load_retention_policy, prune_imports, prune_scans, run_prune_policy,
    run_relations_backfill,
};
use crate::mcp::serve_mcp;
use crate::migrate::migrate_codex_arguments;
use crate::paths::{Paths, resolve_paths};
use crate::provenance::ShowItemOpts;
use crate::query::{
    SearchOpts, collect_stats_until, collect_status, compute_read_budget, explain_search,
    parse_code_reference, partial_stats_on_timeout, search, show_item,
};
use crate::scans::{ScanDiff, SourceScanRow, changed_scans, list_scans, scan_diff, show_scan};
use crate::security::hex_decode;
use crate::sessions::{SessionFilters, SessionResult, list_sessions_until, search_sessions};
use crate::sql_cmd::{execute_read_only_sql, write_csv};
use crate::trust::{
    TrustReviewOpts, backfill_provenance, inspect_stored_item_injection_status,
    parse_capability_json, process_stdin_carries_handoff_pipe, read_capability_handoff,
    review_trust,
};
use crate::{COMPONENT_NAME, ENGINE_VERSION, EvidenceError, TARGET_SCHEMA_VERSION};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_NOT_PORTED: i32 = 2;

pub const PORTED_COMMANDS: &[&str] = &[
    "init",
    "import",
    "status",
    "sources",
    "scans",
    "search",
    "show",
    "explain",
    "stats",
    "diff",
    "sql",
    "evidence",
    "mcp",
    "doctor",
    "trust",
    "export",
    "relations",
    "compact",
    "prune",
    "migrate",
    "sessions",
    "version",
];

pub const UNPORTED_COMMANDS: &[&str] = &["serve", "watch", "schedule", "crawl", "adapter", "fork"];

pub const UNPORTED_IMPORT_SUBCOMMANDS: &[&str] = &[
    "discovered",
    "stationtrail",
    "sourceharvest",
    "codex",
    "openclaw",
    "claude",
    "pi",
    "hermes",
    "opencode",
    "cursor",
    "grok",
    "antigravity",
    "chatgpt-export",
    "claude-export",
];

fn fatalf<W: Write>(errw: &mut W, msg: impl std::fmt::Display) -> i32 {
    let _ = writeln!(errw, "{msg}");
    EXIT_ERROR
}

fn write_json<W: Write, T: Serialize>(out: &mut W, value: &T) {
    if let Ok(s) = serde_json::to_string_pretty(value) {
        let _ = writeln!(out, "{s}");
    }
}

pub type ParsedFlags = (HashMap<String, String>, HashSet<String>, Vec<String>);

pub fn split_flags(
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<ParsedFlags, String> {
    let value_set: HashSet<&str> = value_flags.iter().copied().collect();
    let bool_set: HashSet<&str> = bool_flags.iter().copied().collect();

    let mut values = HashMap::new();
    let mut bools = HashSet::new();
    let mut rest = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            rest.extend(args[i + 1..].iter().cloned());
            break;
        }
        let Some(name_val) = arg.strip_prefix("--") else {
            rest.push(arg.clone());
            i += 1;
            continue;
        };
        let (name, inline_val) = match name_val.split_once('=') {
            Some((n, v)) => (n, v),
            None => (name_val, ""),
        };
        if value_set.contains(name) {
            let val = if inline_val.is_empty() {
                i += 1;
                if i >= args.len() {
                    return Err(format!("--{name} requires a value"));
                }
                args[i].clone()
            } else {
                inline_val.to_string()
            };
            values.insert(name.to_string(), val);
            i += 1;
            continue;
        }
        if bool_set.contains(name) {
            if !inline_val.is_empty() {
                return Err(format!("--{name} does not take a value"));
            }
            bools.insert(name.to_string());
            i += 1;
            continue;
        }
        return Err(format!("unknown flag --{name}"));
    }
    Ok((values, bools, rest))
}

fn wants_help(args: &[String]) -> bool {
    for arg in args {
        if arg == "--" {
            return false;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
    }
    false
}

fn write_usage<W: Write>(out: &mut W) {
    let _ = writeln!(
        out,
        "{COMPONENT_NAME} version | init | import | status | sources | scans | search | show | explain | stats | diff | sql | sessions | evidence | mcp | doctor | trust | export | relations | compact | prune | migrate"
    );
}

fn write_command_help<W: Write>(out: &mut W, cmd: &str) {
    const FILTER_FLAGS: &str = "[--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE]";
    let (usage, desc) = match cmd {
        "version" => ("version".to_string(), "Print the Brigade Evidence version."),
        "init" => (
            "init".to_string(),
            "Initialize the evidence archive database and directories.",
        ),
        "import" => (
            "import adapter <path> [--source <kind>] [--json]".to_string(),
            "Import adapter.v1 JSONL evidence records into the archive.",
        ),
        "import adapter" => (
            "import adapter <path> --source <kind> [--json]".to_string(),
            "Import adapter.v1 JSONL records from a file or stdin ('-').",
        ),
        "status" => (
            "status [--json]".to_string(),
            "Show archive status and counts.",
        ),
        "sources" => (
            "sources discover --json".to_string(),
            "Discover local agent session and export roots.",
        ),
        "sources discover" => (
            "sources discover [--json]".to_string(),
            "Discover local agent session and export roots.",
        ),
        "scans" => (
            "scans list|show|diff|changed".to_string(),
            "Inspect recorded source scans and detect file changes.",
        ),
        "scans list" => (
            "scans list [--json] [--source KIND]".to_string(),
            "List recorded source scans.",
        ),
        "scans show" => (
            "scans show <id-or-path> [--json]".to_string(),
            "Show one recorded source scan.",
        ),
        "scans diff" => (
            "scans diff <path> [--json]".to_string(),
            "Compare one file on disk against its recorded source scan.",
        ),
        "scans changed" => (
            "scans changed [--json] [--source KIND]".to_string(),
            "List recorded source scans whose files changed or went missing.",
        ),
        "diff" => (
            "diff [<base-db>] <fork-db> [--json]".to_string(),
            "Structurally compare items and relations across two evidence archives.",
        ),
        "search" => (
            format!(
                "search <query> [--json] [--limit N] {FILTER_FLAGS} [--code-reference REF] [--origin ORIGIN] [--modality MODALITY] [--trust-label LABEL]"
            ),
            "Search archived evidence.",
        ),
        "show" => (
            "show <item-id> [--json] [--include-untrusted-body] [--forensic-content]".to_string(),
            "Show one archived item.",
        ),
        "explain" => (
            format!("explain <query> [--json] [--limit N] {FILTER_FLAGS} [--code-reference REF]"),
            "Explain search matches.",
        ),
        "stats" => (
            "stats [--json] [--budget 25s]".to_string(),
            "Show archive statistics.",
        ),
        "sql" => ("sql <select> [--json]".to_string(), "Run read-only SQL."),
        "evidence" => (
            "evidence <query>|show <bundle-id>|list [--json] [--markdown] [--include-related] [--include-artifact-text] [--limit N] [--source KIND] [--project NAME] [--from DATE] [--to DATE] [--code-reference REF]".to_string(),
            "Build, show, or list authenticated evidence bundles.",
        ),
        "mcp" => (
            "mcp".to_string(),
            "Run the stdio JSON-RPC MCP server (read-only search/show/list_sources plus evidence bundle tools).",
        ),
        "doctor" => (
            "doctor [--json] [--mcp] [--archive] | doctor provenance backfill [--json] [--batch N] [--after ID]".to_string(),
            "Open/migrate archive as needed and run archive, permissions, FTS, wrapper tool, and MCP health checks.",
        ),
        "trust" => (
            "trust review --item ID --content-hash DIGEST [--to-label reviewed|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]".to_string(),
            "Review item trust labels and injection status with an operator capability.",
        ),
        "export" => (
            "export markdown --out <dir>".to_string(),
            "Export live evidence items as Markdown files with collision-resistant filenames.",
        ),
        "relations" => (
            "relations backfill [--json]".to_string(),
            "Resolve unresolved relation target_item_id links in the archive.",
        ),
        "compact" => (
            "compact [--json]".to_string(),
            "Checkpoint WAL, analyze, vacuum, and optimize the evidence archive.",
        ),
        "prune" => (
            "prune imports|scans|policy ...".to_string(),
            "Prune old imports, missing source scans, or retention-policy operational noise.",
        ),
        "sessions" => (
            "sessions list|search ...".to_string(),
            "List or search archived agent sessions and conversations.",
        ),
        "sessions list" => (
            "sessions list [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json] [--budget 25s]".to_string(),
            "List archived agent sessions and conversations.",
        ),
        "sessions search" => (
            "sessions search <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]".to_string(),
            "Search archived agent sessions and conversations.",
        ),
        _ => (cmd.to_string(), ""),
    };
    let _ = writeln!(out, "usage: {COMPONENT_NAME} {usage}");
    let _ = writeln!(out);
    let _ = writeln!(out, "{desc}");
}

fn parse_limit(value: Option<&String>, fallback: i64) -> Result<i64, String> {
    let Some(raw) = value.filter(|s| !s.is_empty()) else {
        return Ok(fallback);
    };
    let n: i64 = raw.parse().map_err(|_| "invalid --limit".to_string())?;
    if n < 0 {
        return Err("invalid --limit".to_string());
    }
    Ok(n)
}

fn format_go_int_map(val: Option<&Value>) -> String {
    let Some(Value::Object(map)) = val else {
        return "map[]".to_string();
    };
    let mut parts = Vec::with_capacity(map.len());
    for (k, v) in map {
        parts.push(format!("{k}:{v}"));
    }
    format!("map[{}]", parts.join(" "))
}

pub fn run<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        write_usage(out);
        return EXIT_OK;
    }

    let cmd = args[0].as_str();
    let rest_args = &args[1..];

    if UNPORTED_COMMANDS.contains(&cmd) {
        let _ = writeln!(errw, "not ported in Rust: {cmd}");
        return EXIT_NOT_PORTED;
    }

    if !PORTED_COMMANDS.contains(&cmd) {
        return fatalf(errw, format!("unknown command: {cmd}"));
    }

    if !matches!(
        cmd,
        "import" | "doctor" | "evidence" | "trust" | "migrate" | "sessions" | "sources" | "scans"
    ) && wants_help(rest_args)
    {
        write_command_help(out, cmd);
        return EXIT_OK;
    }

    match cmd {
        "version" => {
            let _ = writeln!(out, "{COMPONENT_NAME} {ENGINE_VERSION}");
            EXIT_OK
        }
        "init" => cmd_init(rest_args, out, errw),
        "import" => cmd_import(rest_args, out, errw),
        "status" => cmd_status(rest_args, out, errw),
        "sources" => cmd_sources(rest_args, out, errw),
        "scans" => cmd_scans(rest_args, out, errw),
        "search" => cmd_search(rest_args, out, errw),
        "show" => cmd_show(rest_args, out, errw),
        "explain" => cmd_explain(rest_args, out, errw),
        "stats" => cmd_stats(rest_args, out, errw),
        "diff" => cmd_diff(rest_args, out, errw),
        "sql" => cmd_sql(rest_args, out, errw),
        "sessions" => cmd_sessions(rest_args, out, errw),
        "evidence" => cmd_evidence(rest_args, out, errw),
        "mcp" => cmd_mcp(rest_args, out, errw),
        "doctor" => cmd_doctor(rest_args, out, errw),
        "trust" => cmd_trust(rest_args, out, errw),
        "export" => cmd_export(rest_args, out, errw),
        "relations" => cmd_relations(rest_args, out, errw),
        "compact" => cmd_compact(rest_args, out, errw),
        "prune" => cmd_prune(rest_args, out, errw),
        "migrate" => cmd_migrate(rest_args, out, errw),
        _ => fatalf(errw, format!("unknown command: {cmd}")),
    }
}

fn cmd_init<WOut: Write, WErr: Write>(_args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let paths = resolve_paths();
    if let Err(err) = ensure_private_dir(Path::new(&paths.data_dir)) {
        return fatalf(errw, format!("init: {err}"));
    }
    if let Err(err) = ensure_private_dir(Path::new(&paths.cache_dir)) {
        return fatalf(errw, format!("init: {err}"));
    }
    let db_path = Path::new(&paths.db_path);
    let conn = match open_migrated(db_path) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("init: {err}")),
    };
    drop(conn);
    let _ = chmod_private_file(db_path);

    #[derive(Serialize)]
    struct InitPayload<'a> {
        ok: bool,
        paths: &'a Paths,
        schema_version: u32,
    }
    write_json(
        out,
        &InitPayload {
            ok: true,
            paths: &paths,
            schema_version: TARGET_SCHEMA_VERSION,
        },
    );
    EXIT_OK
}

fn cmd_import<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} import adapter|stationtrail|codex|openclaw|claude|pi|hermes|opencode|cursor|grok|antigravity|chatgpt-export|claude-export <path>"
            ),
        );
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        write_command_help(out, "import");
        return EXIT_OK;
    }
    let subcmd = args[0].as_str();
    let sub_args = &args[1..];
    if subcmd == "adapter" {
        if wants_help(sub_args) {
            write_command_help(out, "import adapter");
            return EXIT_OK;
        }
        return cmd_import_adapter(sub_args, out, errw);
    }
    if UNPORTED_IMPORT_SUBCOMMANDS.contains(&subcmd) {
        let _ = writeln!(errw, "not ported in Rust: import {subcmd}");
        return EXIT_NOT_PORTED;
    }
    fatalf(
        errw,
        format!(
            "usage: {COMPONENT_NAME} import adapter|discovered|stationtrail|sourceharvest|codex|openclaw|claude|pi|hermes|opencode|cursor|grok|antigravity|chatgpt-export|claude-export <path>"
        ),
    )
}

fn cmd_import_adapter<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) = match split_flags(args, &["source"], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("import: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} import adapter <path> --source <kind>"),
        );
    }
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("import: {err}")),
    };

    let as_json = bools.contains("json");
    let source_override = values.get("source").map(String::as_str).unwrap_or("");
    let target = rest[0].as_str();

    let (mut result, outcome) = if as_json {
        if target == "-" {
            let stdin = std::io::stdin();
            let lock = stdin.lock();
            import_adapter_reader_progress(
                &mut conn,
                lock,
                "stdin://adapter",
                source_override,
                None::<fn(usize)>,
            )
        } else {
            import_adapter_file_progress(
                &mut conn,
                Path::new(target),
                source_override,
                None::<fn(usize)>,
            )
        }
    } else {
        let mut progress = |inserted: usize| {
            let _ = write!(errw, "\rimporting... {inserted} records committed");
        };
        let res = if target == "-" {
            let stdin = std::io::stdin();
            let lock = stdin.lock();
            import_adapter_reader_progress(
                &mut conn,
                lock,
                "stdin://adapter",
                source_override,
                Some(&mut progress),
            )
        } else {
            import_adapter_file_progress(
                &mut conn,
                Path::new(target),
                source_override,
                Some(&mut progress),
            )
        };
        let _ = write!(errw, "\r\x1b[K");
        res
    };

    if let Err(err) = outcome {
        if as_json {
            if result.status.is_empty() {
                result.status = "failed".to_string();
                result.errors = vec![err.to_string()];
            }
            write_json(out, &result);
        }
        return fatalf(errw, format!("import: {err}"));
    }

    if as_json {
        write_json(out, &result);
    } else {
        let _ = writeln!(
            out,
            "imported={} warnings={} already_known={} source={}",
            result.inserted_items,
            result.warning_count(),
            result.already_known,
            result.source_kind
        );
    }
    EXIT_OK
}

fn cmd_status<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("status: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(errw, format!("usage: {COMPONENT_NAME} status [--json]"));
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("status: {err}")),
    };
    let status = match collect_status(&conn, &paths) {
        Ok(s) => s,
        Err(err) => return fatalf(errw, format!("status: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &status);
    } else {
        let _ = writeln!(
            out,
            "schema={} items={} sources={} db={}",
            status.schema_version, status.items, status.sources, paths.db_path
        );
    }
    EXIT_OK
}

fn cmd_search<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let value_flags = [
        "source",
        "collection",
        "kind",
        "actor-type",
        "project",
        "tags",
        "from",
        "to",
        "limit",
        "code-reference",
        "origin",
        "modality",
        "trust-label",
    ];
    let (values, bools, rest) = match split_flags(args, &value_flags, &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("search: {err}")),
    };
    let limit: i64 = match values.get("limit").filter(|s| !s.is_empty()) {
        Some(raw) => match raw.trim().parse::<i64>() {
            Ok(n) => n,
            Err(_) => return fatalf(errw, "search: invalid --limit"),
        },
        None => 20,
    };
    let code_reference = match parse_code_reference(
        values
            .get("code-reference")
            .map(String::as_str)
            .unwrap_or(""),
    ) {
        Ok(cr) => cr,
        Err(err) => return fatalf(errw, format!("search: {err}")),
    };
    if rest.is_empty() && code_reference.is_none() {
        return fatalf(errw, format!("usage: {COMPONENT_NAME} search <query>"));
    }
    let query = rest.join(" ");
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("search: {err}")),
    };
    let opts = SearchOpts {
        query: query.clone(),
        source: values.get("source").cloned().unwrap_or_default(),
        collection: values.get("collection").cloned().unwrap_or_default(),
        kind: values.get("kind").cloned().unwrap_or_default(),
        actor_type: values.get("actor-type").cloned().unwrap_or_default(),
        from: values.get("from").cloned().unwrap_or_default(),
        to: values.get("to").cloned().unwrap_or_default(),
        project: values.get("project").cloned().unwrap_or_default(),
        tags: values.get("tags").cloned().unwrap_or_default(),
        origin: values.get("origin").cloned().unwrap_or_default(),
        modality: values.get("modality").cloned().unwrap_or_default(),
        trust_label: values.get("trust-label").cloned().unwrap_or_default(),
        limit,
        code_reference,
        ranked_discovery: true,
    };
    let results = match search(&conn, opts) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("search: {err}")),
    };
    if bools.contains("json") {
        #[derive(Serialize)]
        struct SearchJsonPayload<'a> {
            query: &'a str,
            results: &'a [crate::query::SearchResult],
        }
        write_json(
            out,
            &SearchJsonPayload {
                query: &query,
                results: &results,
            },
        );
    } else {
        for r in &results {
            if r.integrity_mismatch {
                let _ = writeln!(
                    out,
                    "{} [{}/{}] integrity_mismatch=true",
                    r.id, r.source_kind, r.kind
                );
            } else {
                let _ = writeln!(out, "{} [{}/{}] {}", r.id, r.source_kind, r.kind, r.snippet);
            }
        }
    }
    EXIT_OK
}

fn cmd_show<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (_, bools, rest) = match split_flags(
        args,
        &[],
        &["json", "include-untrusted-body", "forensic-content"],
    ) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("show: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} show <item-id> [--json] [--include-untrusted-body] [--forensic-content]"
            ),
        );
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("show: {err}")),
    };
    let opts = ShowItemOpts {
        include_untrusted_body: bools.contains("include-untrusted-body"),
        forensic_content: bools.contains("forensic-content"),
    };
    let item = match show_item(&conn, &rest[0], opts) {
        Ok(i) => i,
        Err(err) => return fatalf(errw, format!("show: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &item);
        return EXIT_OK;
    }

    let id = item.get("id").and_then(Value::as_str).unwrap_or("");
    let _ = writeln!(out, "{id}");
    if let Some(display) = item
        .get("provenance_display")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "{display}");
    }
    if item
        .get("integrity_mismatch")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let _ = writeln!(out, "integrity_mismatch: true");
    }
    if let Some(warning) = item
        .get("integrity_warning")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(out, "{warning}");
    }
    let live = item.get("live").and_then(Value::as_bool).unwrap_or(false);
    if item
        .get("untrusted_body_omitted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let _ = writeln!(
            out,
            "live={live} untrusted_body_omitted=true (pass --include-untrusted-body to reveal text/raw)"
        );
        return EXIT_OK;
    }
    if item
        .get("integrity_body_omitted")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let _ = writeln!(
            out,
            "live={live} integrity_body_omitted=true (pass --forensic-content to reveal text/raw)"
        );
        return EXIT_OK;
    }
    let text = item.get("text").and_then(Value::as_str).unwrap_or("");
    let _ = writeln!(out, "{text}");
    EXIT_OK
}

fn cmd_explain<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let value_flags = [
        "source",
        "collection",
        "kind",
        "actor-type",
        "project",
        "tags",
        "from",
        "to",
        "limit",
        "code-reference",
    ];
    let (values, bools, rest) = match split_flags(args, &value_flags, &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("explain: {err}")),
    };
    if rest.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} explain <query> [--json] [--limit N] [--source KIND] [--collection ID] [--kind KIND] [--actor-type TYPE] [--project NAME] [--tags LIST] [--from DATE] [--to DATE]"
            ),
        );
    }
    let limit = match parse_limit(values.get("limit"), 20) {
        Ok(n) => n,
        Err(err) => return fatalf(errw, format!("explain: {err}")),
    };
    let query = rest.join(" ");
    let code_reference = match parse_code_reference(
        values
            .get("code-reference")
            .map(String::as_str)
            .unwrap_or(""),
    ) {
        Ok(cr) => cr,
        Err(err) => return fatalf(errw, format!("explain: {err}")),
    };
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("explain: {err}")),
    };
    let opts = SearchOpts {
        query: query.clone(),
        source: values.get("source").cloned().unwrap_or_default(),
        collection: values.get("collection").cloned().unwrap_or_default(),
        kind: values.get("kind").cloned().unwrap_or_default(),
        actor_type: values.get("actor-type").cloned().unwrap_or_default(),
        from: values.get("from").cloned().unwrap_or_default(),
        to: values.get("to").cloned().unwrap_or_default(),
        project: values.get("project").cloned().unwrap_or_default(),
        tags: values.get("tags").cloned().unwrap_or_default(),
        limit,
        code_reference,
        ranked_discovery: false,
        ..SearchOpts::default()
    };
    let result = match explain_search(&conn, opts) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("explain: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &result);
    } else {
        let fts = result
            .get("fts_query")
            .and_then(Value::as_str)
            .unwrap_or("");
        let count = result
            .get("result_count")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        let sources = format_go_int_map(result.get("source_counts"));
        let kinds = format_go_int_map(result.get("kind_counts"));
        let _ = writeln!(
            out,
            "query={query:?} fts={fts:?} results={count} sources={sources} kinds={kinds}"
        );
    }
    EXIT_OK
}

fn cmd_stats<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (values, bools, rest) = match split_flags(args, &["budget"], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("stats: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} stats [--json] [--budget 25s]"),
        );
    }
    let budget = match compute_read_budget(values.get("budget").map(String::as_str)) {
        Ok(b) => b,
        Err(err) => return fatalf(errw, format!("stats: {err}")),
    };
    let deadline = std::time::Instant::now() + budget;
    let paths = resolve_paths();
    let db_path = Path::new(&paths.db_path);
    let stats = match open_readonly_with_deadline(db_path, deadline) {
        Ok(conn) => match collect_stats_until(&conn, db_path, deadline) {
            Ok(s) => s,
            Err(err) => return fatalf(errw, format!("stats: {err}")),
        },
        Err(EvidenceError::Busy(_)) => partial_stats_on_timeout(db_path),
        Err(err) => return fatalf(errw, format!("stats: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &stats);
        return EXIT_OK;
    }
    if stats
        .get("timed_out")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        let _ = writeln!(out, "partial results (deadline exceeded)");
    }
    if let Some(Value::Object(totals)) = stats.get("totals") {
        for name in [
            "sources",
            "collections",
            "items",
            "artifacts",
            "relations",
            "unresolved_relations",
        ] {
            if let Some(count) = totals.get(name) {
                let _ = write!(out, "{name}={count} ");
            }
        }
    }
    let _ = writeln!(out, "db={}", paths.db_path);
    EXIT_OK
}

fn cmd_sql<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("sql: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sql <select> [--json]"),
        );
    }
    let query = &rest[0];
    if let Err(err) = crate::sql_cmd::validate_read_only_sql(query) {
        return fatalf(errw, format!("sql: {err}"));
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("sql: {err}")),
    };
    let rows = match execute_read_only_sql(&conn, query) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("sql: {err}")),
    };
    if bools.contains("json") {
        let mut payload = Map::new();
        if rows.is_empty() {
            payload.insert("rows".to_string(), Value::Null);
        } else {
            payload.insert(
                "rows".to_string(),
                serde_json::to_value(&rows).unwrap_or(Value::Null),
            );
        }
        write_json(out, &payload);
    } else if let Err(err) = write_csv(out, &rows) {
        return fatalf(errw, format!("sql: {err}"));
    }
    EXIT_OK
}

fn cmd_evidence<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        write_command_help(out, "evidence");
        return EXIT_OK;
    }
    if let Some(first) = args.first() {
        match first.as_str() {
            "show" => return cmd_evidence_show(&args[1..], out, errw),
            "list" => return cmd_evidence_list(&args[1..], out, errw),
            _ => {}
        }
    }
    let (values, bools, rest) = match split_flags(
        args,
        &["source", "from", "to", "limit", "project", "code-reference"],
        &[
            "json",
            "markdown",
            "include-related",
            "include-artifact-text",
        ],
    ) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    if rest.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} evidence <query>|show <bundle-id>|list [--json] [--markdown] [--include-related] [--include-artifact-text] [--limit N] [--source KIND] [--project NAME] [--from DATE] [--to DATE]"
            ),
        );
    }
    let limit = match parse_limit(values.get("limit"), 20) {
        Ok(n) => n,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    let query = rest.join(" ");
    let code_reference = match parse_code_reference(
        values
            .get("code-reference")
            .map(String::as_str)
            .unwrap_or(""),
    ) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    let mut outbound = match build_evidence_outbound(
        &mut conn,
        EvidenceOpts {
            search: SearchOpts {
                query,
                source: values.get("source").cloned().unwrap_or_default(),
                project: values.get("project").cloned().unwrap_or_default(),
                from: values.get("from").cloned().unwrap_or_default(),
                to: values.get("to").cloned().unwrap_or_default(),
                limit,
                code_reference,
                ..Default::default()
            },
            include_related: bools.contains("include-related"),
            include_artifact_text: bools.contains("include-artifact-text"),
        },
        None,
    ) {
        Ok(o) => o,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    if let Err(err) = save_evidence_outbound(&paths, &mut outbound) {
        return fatalf(errw, format!("evidence: {err}"));
    }
    let body = match finalize_evidence_response(&outbound) {
        Ok(b) => b,
        Err(err) => return fatalf(errw, format!("evidence: {err}")),
    };
    if bools.contains("markdown") && !bools.contains("json") {
        render_evidence_markdown(out, &body);
        return EXIT_OK;
    }
    write_evidence_json(out, &body);
    EXIT_OK
}

fn cmd_evidence_show<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if wants_help(args) {
        let _ = writeln!(
            out,
            "usage: {COMPONENT_NAME} evidence show <bundle-id> [--json] [--markdown]"
        );
        return EXIT_OK;
    }
    let (_, bools, rest) = match split_flags(args, &[], &["json", "markdown"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("evidence show: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} evidence show <bundle-id> [--json] [--markdown]"),
        );
    }
    let paths = resolve_paths();
    let body = match regenerate_evidence_bundle(&paths, &rest[0]) {
        Ok(b) => b,
        Err(err) => return fatalf(errw, format!("evidence show: {err}")),
    };
    if bools.contains("markdown") && !bools.contains("json") {
        render_evidence_markdown(out, &body);
        return EXIT_OK;
    }
    write_evidence_json(out, &body);
    EXIT_OK
}

fn cmd_evidence_list<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if wants_help(args) {
        let _ = writeln!(out, "usage: {COMPONENT_NAME} evidence list [--json]");
        return EXIT_OK;
    }
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("evidence list: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} evidence list [--json]"),
        );
    }
    let paths = resolve_paths();
    let body = match list_evidence_bundles(&paths) {
        Ok(b) => b,
        Err(err) => return fatalf(errw, format!("evidence list: {err}")),
    };
    if bools.contains("json") {
        write_evidence_json(out, &body);
    } else {
        render_evidence_list_text(out, &body);
    }
    EXIT_OK
}

fn cmd_mcp<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if !args.is_empty() {
        return fatalf(errw, format!("usage: {COMPONENT_NAME} mcp"));
    }
    let stdin = std::io::stdin();
    let locked = stdin.lock();
    if let Err(err) = serve_mcp(locked, out) {
        return fatalf(errw, format!("mcp: {err}"));
    }
    EXIT_OK
}

fn cmd_doctor<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        let _ = writeln!(
            out,
            "usage: {COMPONENT_NAME} doctor [--json] [--mcp] [--archive]"
        );
        let _ = writeln!(
            out,
            "       {COMPONENT_NAME} doctor provenance backfill [--json] [--batch N] [--after ID]"
        );
        return EXIT_OK;
    }
    if args.first().map(String::as_str) == Some("provenance") {
        return cmd_doctor_provenance(&args[1..], out, errw);
    }
    let (_, bools, rest) = match split_flags(args, &[], &["json", "mcp", "archive"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("doctor: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} doctor [--json] [--mcp] [--archive]"),
        );
    }
    let paths = resolve_paths();
    let report = run_doctor(
        &paths,
        DoctorOpts {
            check_mcp: bools.contains("mcp"),
            check_archive: bools.contains("archive"),
        },
    );
    if bools.contains("json") || report.checks.iter().any(|c| c.name == "database" && !c.ok) {
        write_json(out, &report.payload);
    } else {
        for c in &report.checks {
            let _ = writeln!(out, "{} ok={} {}", c.name, c.ok, c.detail);
        }
    }
    if report.ok { EXIT_OK } else { EXIT_ERROR }
}

fn cmd_doctor_provenance<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} doctor provenance backfill [--json] [--batch N] [--after ID]"
            ),
        );
    }
    match args[0].as_str() {
        "backfill" => cmd_doctor_provenance_backfill(&args[1..], out, errw),
        _ => fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} doctor provenance backfill [--json] [--batch N] [--after ID]"
            ),
        ),
    }
}

fn cmd_doctor_provenance_backfill<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if wants_help(args) {
        let _ = writeln!(
            out,
            "usage: {COMPONENT_NAME} doctor provenance backfill [--json] [--batch N] [--after ID]"
        );
        return EXIT_OK;
    }
    let (values, bools, rest) = match split_flags(args, &["batch", "after"], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("doctor provenance backfill: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} doctor provenance backfill [--json] [--batch N] [--after ID]"
            ),
        );
    }
    let batch = match values.get("batch").filter(|s| !s.is_empty()) {
        Some(raw) => match raw.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => return fatalf(errw, "doctor provenance backfill: invalid --batch"),
        },
        None => 100,
    };
    let after = values.get("after").map(String::as_str).unwrap_or("");
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("doctor provenance backfill: {err}")),
    };
    let result = match backfill_provenance(&mut conn, batch, after) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("doctor provenance backfill: {err}")),
    };
    if bools.contains("json") {
        let payload = serde_json::json!({
            "ok": true,
            "scanned": result.scanned,
            "updated": result.updated,
            "skipped": result.skipped,
            "malformed": result.malformed,
            "events": result.events,
            "cursor": result.cursor,
            "remaining": result.remaining,
            "evidence": result.evidence,
        });
        write_json(out, &payload);
    } else {
        let _ = writeln!(
            out,
            "scanned={} updated={} skipped={} malformed={} events={} cursor={} remaining={}",
            result.scanned,
            result.updated,
            result.skipped,
            result.malformed,
            result.events,
            result.cursor,
            result.remaining
        );
    }
    EXIT_OK
}

fn cmd_trust<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        write_command_help(out, "trust");
        return EXIT_OK;
    }
    if args.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} trust review --item ID --content-hash DIGEST [--to-label reviewed|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]"
            ),
        );
    }
    match args[0].as_str() {
        "review" => cmd_trust_review(&args[1..], out, errw),
        _ => fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} trust review --item ID --content-hash DIGEST [--to-label reviewed|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]"
            ),
        ),
    }
}

fn cmd_trust_review<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if wants_help(args) {
        let _ = writeln!(
            out,
            "usage: {COMPONENT_NAME} trust review --item ID --content-hash DIGEST [--to-label reviewed|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]"
        );
        return EXIT_OK;
    }
    let (values, bools, rest) = match split_flags(
        args,
        &[
            "item",
            "content-hash",
            "to-label",
            "operator-command",
            "capability",
        ],
        &["json", "mark-injection-clean"],
    ) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("trust review: {err}")),
    };
    let item = values.get("item").map(String::as_str).unwrap_or("");
    let content_hash = values.get("content-hash").map(String::as_str).unwrap_or("");
    if !rest.is_empty() || item.is_empty() || content_hash.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} trust review --item ID --content-hash DIGEST [--to-label reviewed|verified] [--mark-injection-clean] [--operator-command CMD] [--capability JSON] [--json]"
            ),
        );
    }
    let to_label = values
        .get("to-label")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or("reviewed");
    if to_label != "reviewed" && to_label != "verified" {
        return fatalf(
            errw,
            "trust review: --to-label must be reviewed or verified",
        );
    }
    let operator_command = values
        .get("operator-command")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or("operator:brigade evidence trust review");

    let mut handoff = None;
    if process_stdin_carries_handoff_pipe() {
        let stdin = std::io::stdin();
        let mut locked = stdin.lock();
        match read_capability_handoff(&mut locked) {
            Ok(h) => handoff = h,
            Err(err) => return fatalf(errw, format!("trust review: {err}")),
        }
    }

    let mut capability = None;
    let mut secret: Vec<u8> = Vec::new();
    if let Some(h) = handoff {
        match hex_decode(&h.secret) {
            Ok(decoded) => secret = decoded,
            Err(_) => {
                return fatalf(
                    errw,
                    "trust review: capability hand-off secret is malformed",
                );
            }
        }
        capability = h.capability;
    }
    if let Some(raw_cap) = values.get("capability").filter(|s| !s.is_empty()) {
        match parse_capability_json(raw_cap) {
            Ok(parsed) => capability = Some(parsed),
            Err(err) => return fatalf(errw, format!("trust review: {err}")),
        }
    }
    let Some(capability) = capability else {
        return fatalf(
            errw,
            "trust review: operator capability is required; use `brigade evidence trust review`",
        );
    };

    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("trust review: {err}")),
    };
    let mut evidence = Map::new();
    evidence.insert(
        "kind".to_string(),
        Value::String("operator-review".to_string()),
    );
    evidence.insert(
        "operator_command".to_string(),
        Value::String(operator_command.to_string()),
    );
    if let Err(err) = review_trust(
        &mut conn,
        item,
        content_hash,
        to_label,
        operator_command,
        evidence,
        TrustReviewOpts {
            mark_injection_clean: bools.contains("mark-injection-clean"),
            capability: Some(capability),
            capability_secret: secret,
        },
    ) {
        return fatalf(errw, format!("trust review: {err}"));
    }
    let injection_status = inspect_stored_item_injection_status(&conn, item).unwrap_or_default();
    if bools.contains("json") {
        let payload = serde_json::json!({
            "ok": true,
            "item": item,
            "to_label": to_label,
            "content_hash": content_hash,
            "injection_status": injection_status,
            "mark_injection_clean": bools.contains("mark-injection-clean"),
        });
        write_json(out, &payload);
    } else {
        let _ = writeln!(
            out,
            "item={item} to_label={to_label} injection_status={injection_status}"
        );
    }
    EXIT_OK
}

fn cmd_export<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() || args[0] != "markdown" {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} export markdown --out <dir>"),
        );
    }
    let (values, _, rest) = match split_flags(&args[1..], &["out"], &[]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("export: {err}")),
    };
    let out_dir = values.get("out").map(String::as_str).unwrap_or("");
    if !rest.is_empty() || out_dir.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} export markdown --out <dir>"),
        );
    }
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("export: {err}")),
    };
    let n = match export_markdown(&mut conn, Path::new(out_dir)) {
        Ok(n) => n,
        Err(err) => return fatalf(errw, format!("export: {err}")),
    };
    #[derive(Serialize)]
    struct ExportPayload<'a> {
        files: usize,
        ok: bool,
        out: &'a str,
    }
    write_json(
        out,
        &ExportPayload {
            files: n,
            ok: true,
            out: out_dir,
        },
    );
    EXIT_OK
}

fn cmd_relations<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} relations backfill [--json]"),
        );
    }
    match args[0].as_str() {
        "backfill" => cmd_relations_backfill(&args[1..], out, errw),
        _ => fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} relations backfill [--json]"),
        ),
    }
}

fn cmd_relations_backfill<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("relations backfill: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} relations backfill [--json]"),
        );
    }
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("relations backfill: {err}")),
    };
    let report = match run_relations_backfill(&mut conn) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("relations backfill: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else {
        let _ = writeln!(
            out,
            "resolved={} unresolved_before={} unresolved_after={}",
            report.resolved, report.unresolved_before, report.unresolved_after
        );
    }
    EXIT_OK
}

fn cmd_compact<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("compact: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(errw, format!("usage: {COMPONENT_NAME} compact [--json]"));
    }
    let paths = resolve_paths();
    let db_path = Path::new(&paths.db_path);
    let conn = match open_migrated(db_path) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("compact: {err}")),
    };
    let report = match compact_archive(&conn, db_path) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("compact: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else {
        let _ = writeln!(
            out,
            "before={} after={} reclaimed={} db={}",
            report.before_size_bytes,
            report.after_size_bytes,
            report.reclaimed_bytes,
            report.db_path
        );
    }
    EXIT_OK
}

fn cmd_prune<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} prune imports|scans|policy"),
        );
    }
    if args[0].starts_with("--") {
        return cmd_prune_policy(args, out, errw);
    }
    match args[0].as_str() {
        "imports" => cmd_prune_imports(&args[1..], out, errw),
        "scans" => cmd_prune_scans(&args[1..], out, errw),
        "policy" => cmd_prune_policy(&args[1..], out, errw),
        _ => fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} prune imports|scans|policy"),
        ),
    }
}

fn cmd_prune_imports<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) = match split_flags(args, &["before"], &["json", "dry-run"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("prune imports: {err}")),
    };
    let before = values.get("before").map(String::as_str).unwrap_or("");
    if !rest.is_empty() || before.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} prune imports --before DATE [--json] [--dry-run]"),
        );
    }
    let paths = resolve_paths();
    let db_path = Path::new(&paths.db_path);
    let mut conn = match open_migrated(db_path) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("prune imports: {err}")),
    };
    let report = match prune_imports(&mut conn, db_path, before, bools.contains("dry-run")) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("prune imports: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else {
        let _ = writeln!(
            out,
            "imports={} warnings={} dry_run={}",
            report.deleted_imports, report.deleted_warnings, report.dry_run
        );
    }
    EXIT_OK
}

fn cmd_prune_scans<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json", "dry-run", "missing"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("prune scans: {err}")),
    };
    if !rest.is_empty() || !bools.contains("missing") {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} prune scans --missing [--json] [--dry-run]"),
        );
    }
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("prune scans: {err}")),
    };
    let report = match prune_scans(&mut conn, bools.contains("dry-run")) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("prune scans: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else {
        let _ = writeln!(
            out,
            "scans={} dry_run={}",
            report.deleted_scans, report.dry_run
        );
    }
    EXIT_OK
}

fn cmd_prune_policy<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) =
        match split_flags(args, &["policy", "export"], &["json", "dry-run", "apply"]) {
            Ok(parsed) => parsed,
            Err(err) => return fatalf(errw, format!("prune policy: {err}")),
        };
    let apply = bools.contains("apply");
    let dry_run_flag = bools.contains("dry-run");
    if !rest.is_empty() || (apply && dry_run_flag) {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} prune policy [--policy default|FILE] [--json] [--dry-run] [--apply --export PATH]"
            ),
        );
    }
    let policy_arg = values.get("policy").map(String::as_str).unwrap_or("");
    let policy = match load_retention_policy(policy_arg) {
        Ok(p) => p,
        Err(err) => return fatalf(errw, format!("prune policy: {err}")),
    };
    let export_path = values.get("export").map(String::as_str).unwrap_or("");
    if apply && export_path.trim().is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} prune policy [--policy default|FILE] [--json] [--dry-run] [--apply --export PATH]"
            ),
        );
    }
    let paths = resolve_paths();
    let db_path = Path::new(&paths.db_path);
    let mut conn = match open_migrated(db_path) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("prune policy: {err}")),
    };
    let report = match run_prune_policy(&mut conn, db_path, &policy, apply, export_path) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("prune policy: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else if report.dry_run {
        let _ = writeln!(
            out,
            "matched={} dry_run=true policy={}",
            report.matched_items, report.policy
        );
    } else {
        let _ = writeln!(
            out,
            "deleted={} exported={} export={} policy={}",
            report.deleted_items, report.exported_items, report.export_path, report.policy
        );
    }
    EXIT_OK
}

fn write_migrate_help<W: Write>(out: &mut W) -> i32 {
    let _ = writeln!(
        out,
        "usage: {COMPONENT_NAME} migrate codex-arguments [--dry-run] [--apply] [--json]"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Rewrite stored Codex tool-call rows to truncate oversized arguments and remove duplicate arguments."
    );
    let _ = writeln!(
        out,
        "Note: Candidate selection performs a full-table LIKE scan across items for matching metadata."
    );
    EXIT_OK
}

fn cmd_migrate<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} migrate codex-arguments [--dry-run] [--apply] [--json]"
            ),
        );
    }
    if matches!(args[0].as_str(), "--help" | "-h" | "help") {
        return write_migrate_help(out);
    }
    match args[0].as_str() {
        "codex-arguments" => cmd_migrate_codex_arguments(&args[1..], out, errw),
        _ => fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} migrate codex-arguments [--dry-run] [--apply] [--json]"
            ),
        ),
    }
}

fn cmd_migrate_codex_arguments<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["dry-run", "apply", "json", "help"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("migrate codex-arguments: {err}")),
    };
    let mut positional_help = rest.len() == 1 && (rest[0] == "help" || rest[0] == "-h");
    if positional_help {
        for arg in args {
            if arg == "--" {
                positional_help = false;
                break;
            }
            if arg == &rest[0] {
                break;
            }
        }
    }
    if bools.contains("help") || positional_help {
        return write_migrate_help(out);
    }
    if !rest.is_empty() || (bools.contains("apply") && bools.contains("dry-run")) {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} migrate codex-arguments [--dry-run] [--apply] [--json]"
            ),
        );
    }
    let is_dry_run = !bools.contains("apply");
    let paths = resolve_paths();
    let mut conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("migrate codex-arguments: {err}")),
    };
    let report = match migrate_codex_arguments(&mut conn, is_dry_run) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("migrate codex-arguments: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &report);
    } else {
        let prefix = if report.dry_run { "[dry-run] " } else { "" };
        let _ = writeln!(
            out,
            "{prefix}matched {} codex rows with duplicate or oversized arguments",
            report.matched
        );
        let _ = writeln!(out, "{prefix}estimated bytes saved: {}", report.bytes_saved);
        if report.fts_missing > 0 {
            let _ = writeln!(
                out,
                "{prefix}items missing from fts: {}",
                report.fts_missing
            );
        }
        if report.dry_run && report.matched > 0 {
            let _ = writeln!(out, "run with --apply to execute");
        }
    }
    EXIT_OK
}

fn write_sessions<W: Write>(rows: &[SessionResult], out: &mut W) {
    for row in rows {
        let _ = writeln!(
            out,
            "{} {} items={} matches={} last={} path={}",
            row.source_kind,
            row.collection_external_id,
            row.item_count,
            row.match_count,
            row.last_seen,
            row.raw_path
        );
        if !row.snippet.is_empty() {
            let _ = writeln!(out, "  {}", row.snippet);
        }
    }
}

fn cmd_sessions<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sessions list|search"),
        );
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        write_command_help(out, "sessions");
        return EXIT_OK;
    }
    match args[0].as_str() {
        "list" => {
            if wants_help(&args[1..]) {
                write_command_help(out, "sessions list");
                return EXIT_OK;
            }
            cmd_sessions_list(&args[1..], out, errw)
        }
        "search" => {
            if wants_help(&args[1..]) {
                write_command_help(out, "sessions search");
                return EXIT_OK;
            }
            cmd_sessions_search(&args[1..], out, errw)
        }
        _ => fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sessions list|search"),
        ),
    }
}

fn cmd_sessions_list<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) = match split_flags(
        args,
        &["source", "project", "model", "limit", "budget"],
        &["json"],
    ) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("sessions list: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} sessions list [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json] [--budget 25s]"
            ),
        );
    }
    let limit = match parse_limit(values.get("limit"), 50) {
        Ok(n) => n,
        Err(err) => return fatalf(errw, format!("sessions list: {err}")),
    };
    let budget = match compute_read_budget(values.get("budget").map(String::as_str)) {
        Ok(b) => b,
        Err(err) => return fatalf(errw, format!("sessions list: {err}")),
    };
    let deadline = std::time::Instant::now() + budget;
    let filters = SessionFilters {
        source: values
            .get("source")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        project: values
            .get("project")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        model: values
            .get("model")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    let paths = resolve_paths();
    let db_path = Path::new(&paths.db_path);
    let (rows, timed_out) = match open_readonly_with_deadline(db_path, deadline) {
        Ok(conn) => match list_sessions_until(&conn, &filters, limit, deadline) {
            Ok(res) => res,
            Err(err) => return fatalf(errw, format!("sessions list: {err}")),
        },
        Err(EvidenceError::Busy(_)) => (Vec::new(), true),
        Err(err) => return fatalf(errw, format!("sessions list: {err}")),
    };

    if bools.contains("json") {
        // A complete listing has historically reported null for no matches.
        #[derive(Serialize)]
        struct SessionsListPayload<'a> {
            sessions: Option<&'a [SessionResult]>,
            timed_out: bool,
        }
        let sessions_opt = if !timed_out && rows.is_empty() {
            None
        } else {
            Some(rows.as_slice())
        };
        write_json(
            out,
            &SessionsListPayload {
                sessions: sessions_opt,
                timed_out,
            },
        );
    } else {
        if timed_out {
            let _ = writeln!(out, "partial results (deadline exceeded)");
        }
        write_sessions(&rows, out);
    }
    EXIT_OK
}

fn cmd_sessions_search<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) =
        match split_flags(args, &["source", "project", "model", "limit"], &["json"]) {
            Ok(parsed) => parsed,
            Err(err) => return fatalf(errw, format!("sessions search: {err}")),
        };
    if rest.is_empty() {
        return fatalf(
            errw,
            format!(
                "usage: {COMPONENT_NAME} sessions search <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]"
            ),
        );
    }
    let limit = match parse_limit(values.get("limit"), 20) {
        Ok(n) => n,
        Err(err) => return fatalf(errw, format!("sessions search: {err}")),
    };
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("sessions search: {err}")),
    };
    let filters = SessionFilters {
        source: values
            .get("source")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        project: values
            .get("project")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        model: values
            .get("model")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
    };
    let query = rest.join(" ");
    let rows = match search_sessions(&conn, &query, &filters, limit) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("sessions search: {err}")),
    };
    if bools.contains("json") {
        #[derive(Serialize)]
        struct SessionsSearchPayload<'a> {
            query: &'a str,
            sessions: &'a [SessionResult],
        }
        write_json(
            out,
            &SessionsSearchPayload {
                query: &query,
                sessions: &rows,
            },
        );
    } else {
        write_sessions(&rows, out);
    }
    EXIT_OK
}

fn cmd_sources<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sources discover --json"),
        );
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        write_command_help(out, "sources");
        return EXIT_OK;
    }
    if args[0] != "discover" {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sources discover --json"),
        );
    }
    let sub_args = &args[1..];
    if wants_help(sub_args) {
        write_command_help(out, "sources discover");
        return EXIT_OK;
    }
    let (_, bools, rest) = match split_flags(sub_args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("sources discover: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} sources discover --json"),
        );
    }
    let result = discover_sources();
    if bools.contains("json") {
        write_json(out, &result);
    } else {
        for src in &result {
            let _ = writeln!(
                out,
                "{} {} count={} status={}",
                src.source_kind, src.root, src.count, src.status
            );
        }
    }
    EXIT_OK
}

fn cmd_scans<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    if args.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans list|show|diff|changed"),
        );
    }
    if matches!(args[0].as_str(), "-h" | "--help") {
        write_command_help(out, "scans");
        return EXIT_OK;
    }
    let subcmd = args[0].as_str();
    let sub_args = &args[1..];
    match subcmd {
        "list" => {
            if wants_help(sub_args) {
                write_command_help(out, "scans list");
                return EXIT_OK;
            }
            cmd_scans_list(sub_args, out, errw)
        }
        "show" => {
            if wants_help(sub_args) {
                write_command_help(out, "scans show");
                return EXIT_OK;
            }
            cmd_scans_show(sub_args, out, errw)
        }
        "diff" => {
            if wants_help(sub_args) {
                write_command_help(out, "scans diff");
                return EXIT_OK;
            }
            cmd_scans_diff(sub_args, out, errw)
        }
        "changed" => {
            if wants_help(sub_args) {
                write_command_help(out, "scans changed");
                return EXIT_OK;
            }
            cmd_scans_changed(sub_args, out, errw)
        }
        _ => fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans list|show|diff|changed"),
        ),
    }
}

fn cmd_scans_list<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) = match split_flags(args, &["source"], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("scans list: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans list [--json] [--source KIND]"),
        );
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("scans list: {err}")),
    };
    let source = values.get("source").map(String::as_str).unwrap_or("");
    let rows = match list_scans(&conn, source) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("scans list: {err}")),
    };
    if bools.contains("json") {
        #[derive(Serialize)]
        struct ScansListPayload<'a> {
            scans: &'a [SourceScanRow],
        }
        write_json(out, &ScansListPayload { scans: &rows });
    } else {
        for item in &rows {
            let _ = writeln!(
                out,
                "{} {} records={} warnings={}",
                item.source_kind, item.path, item.records_generated, item.warnings
            );
        }
    }
    EXIT_OK
}

fn cmd_scans_show<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("scans show: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans show <id-or-path> --json"),
        );
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("scans show: {err}")),
    };
    let row = match show_scan(&conn, &rest[0]) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("scans show: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &row);
    } else {
        let _ = writeln!(
            out,
            "{} {} records={} warnings={}",
            row.source_kind, row.path, row.records_generated, row.warnings
        );
    }
    EXIT_OK
}

fn cmd_scans_diff<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("scans diff: {err}")),
    };
    if rest.len() != 1 {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans diff <path> --json"),
        );
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("scans diff: {err}")),
    };
    let diff = match scan_diff(&conn, &rest[0]) {
        Ok(d) => d,
        Err(err) => return fatalf(errw, format!("scans diff: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &diff);
    } else {
        let _ = writeln!(
            out,
            "{} changed={} status={}",
            diff.path, diff.changed, diff.status
        );
    }
    EXIT_OK
}

fn cmd_scans_changed<WOut: Write, WErr: Write>(
    args: &[String],
    out: &mut WOut,
    errw: &mut WErr,
) -> i32 {
    let (values, bools, rest) = match split_flags(args, &["source"], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("scans changed: {err}")),
    };
    if !rest.is_empty() {
        return fatalf(
            errw,
            format!("usage: {COMPONENT_NAME} scans changed [--json] [--source KIND]"),
        );
    }
    let paths = resolve_paths();
    let conn = match open_readonly(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("scans changed: {err}")),
    };
    let source = values.get("source").map(String::as_str).unwrap_or("");
    let changed = match changed_scans(&conn, source) {
        Ok(c) => c,
        Err(err) => return fatalf(errw, format!("scans changed: {err}")),
    };
    if bools.contains("json") {
        #[derive(Serialize)]
        struct ScansChangedPayload<'a> {
            changed: &'a [ScanDiff],
        }
        write_json(out, &ScansChangedPayload { changed: &changed });
    } else {
        for item in &changed {
            let _ = writeln!(
                out,
                "{} changed={} status={}",
                item.path, item.changed, item.status
            );
        }
    }
    EXIT_OK
}

fn cmd_diff<WOut: Write, WErr: Write>(args: &[String], out: &mut WOut, errw: &mut WErr) -> i32 {
    let (_, bools, rest) = match split_flags(args, &[], &["json"]) {
        Ok(parsed) => parsed,
        Err(err) => return fatalf(errw, format!("diff: {err}")),
    };
    let (base, base_label, fork, fork_label) = match rest.len() {
        1 => {
            let paths = resolve_paths();
            let base = match open_readonly(Path::new(&paths.db_path)) {
                Ok(c) => c,
                Err(err) => return fatalf(errw, format!("diff: {err}")),
            };
            let fork = match open_ledger_file_readonly(Path::new(&rest[0])) {
                Ok(c) => c,
                Err(err) => return fatalf(errw, format!("diff: {err}")),
            };
            (base, paths.db_path, fork, rest[0].clone())
        }
        2 => {
            let base = match open_ledger_file_readonly(Path::new(&rest[0])) {
                Ok(c) => c,
                Err(err) => return fatalf(errw, format!("diff: {err}")),
            };
            let fork = match open_ledger_file_readonly(Path::new(&rest[1])) {
                Ok(c) => c,
                Err(err) => return fatalf(errw, format!("diff: {err}")),
            };
            (base, rest[0].clone(), fork, rest[1].clone())
        }
        _ => {
            return fatalf(
                errw,
                format!("usage: {COMPONENT_NAME} diff [<base-db>] <fork-db> [--json]"),
            );
        }
    };

    let result = match compute_ledger_diff(&base, &fork, base_label, fork_label) {
        Ok(r) => r,
        Err(err) => return fatalf(errw, format!("diff: {err}")),
    };
    if bools.contains("json") {
        write_json(out, &result);
    } else {
        let _ = writeln!(
            out,
            "items: +{} ~{} -{}  relations: +{} -{}",
            result.items.added,
            result.items.changed,
            result.items.removed,
            result.relations.added,
            result.relations.removed
        );
    }
    EXIT_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unported_commands_fail_explicitly_with_not_ported_code() {
        for cmd in ["crawl", "serve", "watch", "schedule", "adapter", "fork"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&[cmd.to_string()], &mut out, &mut err);
            assert_eq!(code, EXIT_NOT_PORTED, "command {cmd}");
            let msg = String::from_utf8(err).unwrap();
            assert!(msg.contains("not ported in Rust:"), "msg={msg}");
            assert!(out.is_empty());
        }
        for sub in ["codex", "claude", "stationtrail", "discovered"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&["import".to_string(), sub.to_string()], &mut out, &mut err);
            assert_eq!(code, EXIT_NOT_PORTED, "import {sub}");
            let msg = String::from_utf8(err).unwrap();
            assert!(msg.contains("not ported in Rust:"), "msg={msg}");
            assert!(out.is_empty());
        }
    }

    #[test]
    fn unknown_command_exits_with_error() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(&["bogus".to_string()], &mut out, &mut err);
        assert_eq!(code, EXIT_ERROR);
        assert_eq!(String::from_utf8(err).unwrap(), "unknown command: bogus\n");
    }

    #[test]
    fn help_does_not_open_database() {
        for args in [
            vec!["--help".to_string()],
            vec!["init".to_string(), "--help".to_string()],
            vec!["import".to_string(), "--help".to_string()],
            vec![
                "import".to_string(),
                "adapter".to_string(),
                "--help".to_string(),
            ],
            vec!["status".to_string(), "--help".to_string()],
            vec!["sources".to_string(), "--help".to_string()],
            vec![
                "sources".to_string(),
                "discover".to_string(),
                "--help".to_string(),
            ],
            vec!["scans".to_string(), "--help".to_string()],
            vec![
                "scans".to_string(),
                "list".to_string(),
                "--help".to_string(),
            ],
            vec![
                "scans".to_string(),
                "show".to_string(),
                "--help".to_string(),
            ],
            vec![
                "scans".to_string(),
                "diff".to_string(),
                "--help".to_string(),
            ],
            vec![
                "scans".to_string(),
                "changed".to_string(),
                "--help".to_string(),
            ],
            vec!["diff".to_string(), "--help".to_string()],
            vec!["search".to_string(), "-h".to_string()],
            vec!["sql".to_string(), "--help".to_string()],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&args, &mut out, &mut err);
            assert_eq!(code, EXIT_OK);
            assert!(err.is_empty());
            assert!(!out.is_empty());
        }
    }
}
