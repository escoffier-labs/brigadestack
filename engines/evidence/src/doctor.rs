use std::env;
use std::fs;
use std::path::Path;

use rusqlite::Connection;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::archive::{has_fts, open_migrated, user_version};
use crate::mcp::mcp_doctor_checks;
use crate::paths::Paths;
use crate::query::{MEMORY_CAPABILITY, MemoryHealth, collect_aggregate_memory_health};
use crate::security::check_private;
use crate::{ENGINE_VERSION, TARGET_SCHEMA_VERSION};

const HINT_STATION_TRAIL: &str = "install stationtrail from github.com/escoffier-labs/stationtrail and ensure it is on PATH; native imports prefer brigade-evidence crawl sessions";
const HINT_SOURCE_HARVEST: &str = "install sourceharvest from github.com/escoffier-labs/sourceharvest and ensure it is on PATH; without it, import pre-exported adapter JSONL with crawl adapter";
const UNRESOLVED_RELATION_COUNT_SQL: &str = "select count(*) from relations where target_item_id is null and coalesce(target_external_id,'') != ''";

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WrapperToolDoctorEntry {
    pub name: String,
    pub found: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

#[derive(Debug, Clone)]
pub struct DoctorOpts {
    pub check_mcp: bool,
    pub check_archive: bool,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub ok: bool,
    pub checks: Vec<DoctorCheck>,
    pub payload: Value,
}

pub fn run_doctor(paths: &Paths, opts: DoctorOpts) -> DoctorReport {
    let (wrapper_check, wrapper_tools) = wrapper_tools_doctor_check();
    let mut checks = Vec::new();
    checks.push(DoctorCheck {
        name: "paths".to_string(),
        ok: !paths.db_path.is_empty(),
        detail: paths.db_path.clone(),
    });

    let conn = match open_migrated(Path::new(&paths.db_path)) {
        Ok(c) => c,
        Err(err) => {
            checks.push(DoctorCheck {
                name: "database".to_string(),
                ok: false,
                detail: err.to_string(),
            });
            let payload = json!({
                "ok": false,
                "checks": checks,
                "paths": paths,
                "wrapper_tools": wrapper_tools,
            });
            return DoctorReport {
                ok: false,
                checks,
                payload,
            };
        }
    };

    let (version, version_ok) = match user_version(&conn) {
        Ok(v) => (v, v == i64::from(TARGET_SCHEMA_VERSION)),
        Err(_) => (0, false),
    };
    checks.push(DoctorCheck {
        name: "schema".to_string(),
        ok: version_ok,
        detail: format!("version {version}"),
    });
    checks.push(DoctorCheck {
        name: "fts".to_string(),
        ok: has_fts(&conn),
        detail: "sqlite fts5".to_string(),
    });
    checks.push(DoctorCheck {
        name: "permissions".to_string(),
        ok: check_private(Path::new(&paths.data_dir)) && check_private(Path::new(&paths.cache_dir)),
        detail: "runtime dirs private".to_string(),
    });
    checks.push(wrapper_check);

    if opts.check_archive {
        checks.extend(archive_doctor_checks(&conn));
    }

    let mut memory_health_out: Option<MemoryHealth> = None;
    match collect_aggregate_memory_health(&conn, ENGINE_VERSION) {
        Err(err) => {
            checks.push(DoctorCheck {
                name: "memory_projection".to_string(),
                ok: false,
                detail: err.to_string(),
            });
        }
        Ok(mh) if mh.status != "absent" => {
            let ok = mh.status == "completed" && !mh.stale && !mh.partial;
            let detail = format!(
                "capability={} version={} status={} last_completed={} canonical={} live={} hash_divergence={} unresolved={} malformed_skipped={} stale={} partial={}",
                mh.capability,
                mh.engine_version,
                mh.status,
                mh.last_completed_scan_id,
                mh.canonical_count,
                mh.live_count,
                mh.hash_divergence,
                mh.unresolved_relations,
                mh.malformed_skipped,
                mh.stale,
                mh.partial
            );
            checks.push(DoctorCheck {
                name: "memory_projection".to_string(),
                ok,
                detail,
            });
            memory_health_out = Some(mh);
        }
        Ok(_) => {}
    }

    if opts.check_mcp {
        checks.extend(mcp_doctor_checks());
    }

    let ok = checks.iter().all(|c| c.ok);
    let mut payload = Map::new();
    payload.insert("ok".to_string(), Value::Bool(ok));
    payload.insert(
        "checks".to_string(),
        serde_json::to_value(&checks).unwrap_or(Value::Array(Vec::new())),
    );
    payload.insert(
        "paths".to_string(),
        serde_json::to_value(paths).unwrap_or(Value::Null),
    );
    payload.insert(
        "wrapper_tools".to_string(),
        serde_json::to_value(&wrapper_tools).unwrap_or(Value::Array(Vec::new())),
    );
    payload.insert(
        "capability".to_string(),
        json!({
            "engine_version": ENGINE_VERSION,
            "memory": MEMORY_CAPABILITY,
        }),
    );
    payload.insert(
        "engine_version".to_string(),
        Value::String(ENGINE_VERSION.to_string()),
    );
    if let Some(mh) = memory_health_out {
        if let Ok(v) = serde_json::to_value(mh) {
            payload.insert("memory_health".to_string(), v);
        }
    }

    DoctorReport {
        ok,
        checks,
        payload: Value::Object(payload),
    }
}

pub fn archive_doctor_checks(conn: &Connection) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();

    match query_single_string_col(conn, "pragma quick_check") {
        Ok(quick_rows) => {
            let quick_ok = quick_rows.len() == 1 && quick_rows[0] == "ok";
            checks.push(DoctorCheck {
                name: "archive_quick_check".to_string(),
                ok: quick_ok,
                detail: format!("rows={}", quick_rows.len()),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "archive_quick_check".to_string(),
                ok: false,
                detail: err.to_string(),
            });
        }
    }

    match query_row_count(conn, "pragma foreign_key_check") {
        Ok(fk_count) => {
            checks.push(DoctorCheck {
                name: "archive_foreign_keys".to_string(),
                ok: fk_count == 0,
                detail: format!("violations={fk_count}"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "archive_foreign_keys".to_string(),
                ok: false,
                detail: err.to_string(),
            });
        }
    }

    let mut check_count = |name: &str, sql: &str| match scalar_i64(conn, sql) {
        Ok(n) => {
            checks.push(DoctorCheck {
                name: name.to_string(),
                ok: n == 0,
                detail: format!("count={n}"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: name.to_string(),
                ok: false,
                detail: err.to_string(),
            });
        }
    };

    check_count(
        "archive_orphan_events",
        "select count(*) from events e where not exists(select 1 from items i where i.id = e.item_id)",
    );
    check_count(
        "archive_orphan_artifacts",
        "select count(*) from artifacts a where a.item_id is not null and not exists(select 1 from items i where i.id = a.item_id)",
    );
    check_count(
        "archive_orphan_relations",
        "select count(*) from relations r where not exists(select 1 from items i where i.id = r.source_item_id)",
    );
    check_count(
        "archive_missing_relation_targets",
        "select count(*) from relations r where r.target_item_id is not null and not exists(select 1 from items i where i.id = r.target_item_id)",
    );
    check_count(
        "archive_unresolved_relations",
        UNRESOLVED_RELATION_COUNT_SQL,
    );
    check_count(
        "archive_items_missing_fts",
        "select count(*) from items i where i.tombstoned_at is null and not exists(select 1 from item_fts f where f.item_id = i.id)",
    );
    check_count(
        "archive_orphan_fts",
        "select count(*) from item_fts f where not exists(select 1 from items i where i.id = f.item_id)",
    );

    match query_single_string_col(conn, "select path from source_scans order by path") {
        Ok(paths) => {
            let missing_scans = paths
                .into_iter()
                .filter(|path| !path.is_empty() && fs::metadata(path).is_err())
                .count();
            checks.push(DoctorCheck {
                name: "archive_missing_scan_paths".to_string(),
                ok: missing_scans == 0,
                detail: format!("count={missing_scans}"),
            });
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "archive_missing_scan_paths".to_string(),
                ok: false,
                detail: err.to_string(),
            });
        }
    }

    checks
}

pub fn wrapper_tools_doctor_check() -> (DoctorCheck, Vec<WrapperToolDoctorEntry>) {
    let tools: [(&str, String); 10] = [
        ("stationtrail", HINT_STATION_TRAIL.to_string()),
        ("sourceharvest", HINT_SOURCE_HARVEST.to_string()),
        (
            "opencode",
            "install the OpenCode CLI (opencode) to export sessions by ID; file-path imports work without it".to_string(),
        ),
        ("discrawl", hint_crawler("discrawl")),
        ("gitcrawl", hint_crawler("gitcrawl")),
        ("slacrawl", hint_crawler("slacrawl")),
        ("graincrawl", hint_crawler("graincrawl")),
        ("notcrawl", hint_crawler("notcrawl")),
        ("mailcrawl", hint_crawler("mailcrawl")),
        ("telecrawl", hint_crawler("telecrawl")),
    ];

    let mut details = Vec::with_capacity(tools.len());
    let mut entries = Vec::with_capacity(tools.len());
    for (name, hint) in tools {
        if let Some(found_path) = look_path(name) {
            details.push(format!("{name}: found at {found_path}"));
            entries.push(WrapperToolDoctorEntry {
                name: name.to_string(),
                found: true,
                path: found_path,
                hint: String::new(),
            });
        } else {
            details.push(format!("{name}: missing ({hint})"));
            entries.push(WrapperToolDoctorEntry {
                name: name.to_string(),
                found: false,
                path: String::new(),
                hint,
            });
        }
    }

    (
        DoctorCheck {
            name: "wrapper_tools".to_string(),
            ok: true,
            detail: details.join("\n"),
        },
        entries,
    )
}

fn hint_crawler(binary: &str) -> String {
    format!("install {binary} and ensure it is on PATH")
}

fn look_path(binary: &str) -> Option<String> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(binary);
        if is_executable(&candidate) {
            return Some(candidate.to_string_lossy().into_owned());
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{binary}.exe"));
            if is_executable(&exe) {
                return Some(exe.to_string_lossy().into_owned());
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    fs::metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

fn scalar_i64(conn: &Connection, sql: &str) -> Result<i64, rusqlite::Error> {
    conn.query_row(sql, [], |row| row.get::<_, i64>(0))
}

fn query_single_string_col(conn: &Connection, sql: &str) -> Result<Vec<String>, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn query_row_count(conn: &Connection, sql: &str) -> Result<usize, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut count = 0usize;
    while rows.next()?.is_some() {
        count += 1;
    }
    Ok(count)
}
