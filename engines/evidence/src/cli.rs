use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;

use serde::Serialize;
use serde_json::{Map, Value};

use crate::archive::{
    chmod_private_file, ensure_private_dir, open_migrated, open_readonly,
    open_readonly_with_deadline,
};
use crate::ingest::{import_adapter_file_progress, import_adapter_reader_progress};
use crate::paths::{Paths, resolve_paths};
use crate::provenance::ShowItemOpts;
use crate::query::{
    SearchOpts, collect_stats_until, collect_status, compute_read_budget, explain_search,
    parse_code_reference, partial_stats_on_timeout, search, show_item,
};
use crate::sql_cmd::{execute_read_only_sql, write_csv};
use crate::{COMPONENT_NAME, ENGINE_VERSION, EvidenceError, TARGET_SCHEMA_VERSION};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_NOT_PORTED: i32 = 2;

pub const PORTED_COMMANDS: &[&str] = &[
    "init", "import", "status", "search", "show", "explain", "stats", "sql", "version",
];

pub const UNPORTED_COMMANDS: &[&str] = &[
    "sources",
    "scans",
    "sessions",
    "serve",
    "mcp",
    "watch",
    "schedule",
    "crawl",
    "adapter",
    "evidence",
    "export",
    "relations",
    "fork",
    "diff",
    "compact",
    "prune",
    "migrate",
    "doctor",
    "trust",
];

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
        "{COMPONENT_NAME} version | init | import | status | search | show | explain | stats | sql"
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
        let _ = writeln!(
            errw,
            "not ported in Rust S2: {cmd} (use Go engines/evidence-ledger until cutover)"
        );
        return EXIT_NOT_PORTED;
    }

    if !PORTED_COMMANDS.contains(&cmd) {
        return fatalf(errw, format!("unknown command: {cmd}"));
    }

    if cmd != "import" && wants_help(rest_args) {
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
        "search" => cmd_search(rest_args, out, errw),
        "show" => cmd_show(rest_args, out, errw),
        "explain" => cmd_explain(rest_args, out, errw),
        "stats" => cmd_stats(rest_args, out, errw),
        "sql" => cmd_sql(rest_args, out, errw),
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
        let _ = writeln!(
            errw,
            "not ported in Rust S2: import {subcmd} (use Go engines/evidence-ledger until cutover)"
        );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unported_commands_fail_explicitly_with_not_ported_code() {
        for cmd in [
            "crawl",
            "trust",
            "evidence",
            "prune",
            "mcp",
            "relations",
            "serve",
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&[cmd.to_string()], &mut out, &mut err);
            assert_eq!(code, EXIT_NOT_PORTED, "command {cmd}");
            let msg = String::from_utf8(err).unwrap();
            assert!(msg.contains("not ported in Rust S2"), "msg={msg}");
            assert!(out.is_empty());
        }
        for sub in ["codex", "claude", "stationtrail", "discovered"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(&["import".to_string(), sub.to_string()], &mut out, &mut err);
            assert_eq!(code, EXIT_NOT_PORTED, "import {sub}");
            let msg = String::from_utf8(err).unwrap();
            assert!(msg.contains("not ported in Rust S2"), "msg={msg}");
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
