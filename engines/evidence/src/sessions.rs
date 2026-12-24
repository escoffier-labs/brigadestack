use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::Serialize;

use crate::EvidenceError;
use crate::provenance::{content_eligible, inspect_item_integrity};
use crate::query::{
    LIVE_DEFAULT_ITEM_PREDICATE, fts_query, is_busy_or_locked_err, is_interrupt_err,
    live_default_item_predicate_for,
};

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionResult {
    pub source_kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_name: String,
    pub collection_external_id: String,
    pub collection_name: String,
    pub collection_kind: String,
    pub item_count: i64,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub match_count: i64,
    pub first_seen: String,
    pub last_seen: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sample_item_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw_path: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub raw_ordinal: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub snippet: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub preview: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub project: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub workspace: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub harness: String,
}

#[derive(Debug, Clone, Default)]
pub struct SessionFilters {
    pub source: String,
    pub project: String,
    pub model: String,
}

fn append_session_filters(
    where_clauses: &mut Vec<String>,
    params: &mut Vec<SqlValue>,
    filters: &SessionFilters,
) {
    let live_fi = live_default_item_predicate_for("fi");
    if !filters.source.is_empty() {
        where_clauses.push("s.kind = ?".to_string());
        params.push(SqlValue::Text(filters.source.clone()));
    }
    if !filters.project.is_empty() {
        where_clauses.push(format!(
            "exists(
select 1 from items fi
join item_metadata fm on fm.item_id = fi.id
where fi.collection_id = c.id
  and ({live_fi})
  and fm.key in ('project','workspace','workspace_dir','cwd')
  and (fm.value = ? or fm.value like ?)
)"
        ));
        params.push(SqlValue::Text(filters.project.clone()));
        params.push(SqlValue::Text(format!("%{}%", filters.project)));
    }
    if !filters.model.is_empty() {
        where_clauses.push(format!(
            "exists(
select 1 from items fi
join item_metadata fm on fm.item_id = fi.id
where fi.collection_id = c.id
  and ({live_fi})
  and fm.key = 'model'
  and (fm.value = ? or fm.value like ?)
)"
        ));
        params.push(SqlValue::Text(filters.model.clone()));
        params.push(SqlValue::Text(format!("%{}%", filters.model)));
    }
}

fn add_session_metadata(
    conn: &Connection,
    result: &mut SessionResult,
    collection_id: &str,
    filters: &SessionFilters,
) -> Result<(), rusqlite::Error> {
    let sql = format!(
        "select
coalesce(
  min(case when im.key = 'project' and (?2 = '' or im.value = ?2 or im.value like ?3) then im.value end),
  ''
),
coalesce(
  min(case when im.key = 'workspace' and (?2 = '' or im.value = ?2 or im.value like ?3) then im.value end),
  min(case when im.key = 'workspace_dir' and (?2 = '' or im.value = ?2 or im.value like ?3) then im.value end),
  min(case when im.key = 'cwd' and (?2 = '' or im.value = ?2 or im.value like ?3) then im.value end),
  min(case when im.key = 'workspace' then im.value end),
  min(case when im.key = 'workspace_dir' then im.value end),
  min(case when im.key = 'cwd' then im.value end),
  ''
),
coalesce(
  min(case when im.key = 'model' and (?4 = '' or im.value = ?4 or im.value like ?5) then im.value end),
  min(case when im.key = 'model' then im.value end),
  ''
),
coalesce(min(case when im.key = 'harness' then im.value end),'')
from item_metadata im
join items i on i.id = im.item_id
where i.collection_id = ?1
  and ({LIVE_DEFAULT_ITEM_PREDICATE})
  and im.key in ('project','workspace','workspace_dir','cwd','model','harness')
  and im.value != ''"
    );
    let project_like = format!("%{}%", filters.project);
    let model_like = format!("%{}%", filters.model);
    let (project, workspace, model, harness): (String, String, String, String) = conn.query_row(
        &sql,
        params![
            collection_id,
            filters.project,
            project_like,
            filters.model,
            model_like
        ],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    result.project = project;
    result.workspace = workspace;
    result.model = model;
    result.harness = harness;
    Ok(())
}

fn session_preview(conn: &Connection, collection_id: &str) -> Result<String, rusqlite::Error> {
    let sql = format!(
        "select coalesce(i.text,''), i.metadata_json, coalesce(i.raw_json,'')
from items i
left join actors a on a.id = i.actor_id
where i.collection_id = ?
  and ({LIVE_DEFAULT_ITEM_PREDICATE})
order by (case when a.type = 'human' then 0 else 1 end), coalesce(i.created_at,''), i.id
limit 1"
    );
    let row: Option<(String, String, String)> = conn
        .query_row(&sql, [collection_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .optional()?;
    let Some((text, metadata_json, raw_json)) = row else {
        return Ok(String::new());
    };
    let view = inspect_item_integrity(&text, &raw_json, &metadata_json, &[], false);
    if !content_eligible(&view) {
        return Ok(String::new());
    }
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.len() > 200 {
        let mut end = 200;
        while !normalized.is_char_boundary(end) {
            end -= 1;
        }
        Ok(format!("{}…", &normalized[..end]))
    } else {
        Ok(normalized)
    }
}

fn stored_item_content_eligible(conn: &Connection, item_id: &str) -> bool {
    let row: Option<(String, String, String)> = conn
        .query_row(
            "select coalesce(text,''), metadata_json, coalesce(raw_json,'') from items where id = ?",
            [item_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((text, metadata_json, raw_json)) = row else {
        return false;
    };
    let view = inspect_item_integrity(&text, &raw_json, &metadata_json, &[], false);
    content_eligible(&view)
}

fn session_stats(
    conn: &Connection,
    collection_id: &str,
) -> Result<(i64, String, String), EvidenceError> {
    let sql = format!(
        "select count(i.id), coalesce(min(i.created_at),''), coalesce(max(i.created_at),'')
from items i
where i.collection_id = ?
  and ({LIVE_DEFAULT_ITEM_PREDICATE})"
    );
    conn.query_row(&sql, [collection_id], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
    })
    .map_err(|err| EvidenceError::Query(err.to_string()))
}

fn is_deadline_err(err: &rusqlite::Error) -> bool {
    is_interrupt_err(err) || is_busy_or_locked_err(err)
}

pub fn list_sessions_until(
    conn: &Connection,
    filters: &SessionFilters,
    limit: i64,
    deadline: Instant,
) -> Result<(Vec<SessionResult>, bool), EvidenceError> {
    let limit = if limit <= 0 || limit > 200 { 50 } else { limit };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok((Vec::new(), true));
    }
    if let Err(err) = conn.busy_timeout(remaining) {
        if is_deadline_err(&err) {
            return Ok((Vec::new(), true));
        }
        return Err(EvidenceError::Query(err.to_string()));
    }

    let interrupt = conn.get_interrupt_handle();
    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let done_bg = Arc::clone(&done);
    let watchdog = std::thread::spawn(move || {
        let (lock, cvar) = &*done_bg;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*finished {
            let now = Instant::now();
            if now >= deadline {
                interrupt.interrupt();
                break;
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, timeout_res) = cvar
                .wait_timeout(finished, wait)
                .unwrap_or_else(|e| e.into_inner());
            finished = guard;
            if timeout_res.timed_out() && !*finished {
                interrupt.interrupt();
                break;
            }
        }
    });

    let result = list_sessions_inner(conn, filters, limit, deadline);

    {
        let (lock, cvar) = &*done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_all();
    }
    let _ = watchdog.join();

    result
}

fn list_sessions_inner(
    conn: &Connection,
    filters: &SessionFilters,
    limit: i64,
    deadline: Instant,
) -> Result<(Vec<SessionResult>, bool), EvidenceError> {
    let live_ii = live_default_item_predicate_for("ii");
    let mut where_clauses = vec![
        "c.kind in ('agent_session','conversation')".to_string(),
        LIVE_DEFAULT_ITEM_PREDICATE.to_string(),
    ];
    let mut params: Vec<SqlValue> = Vec::new();
    append_session_filters(&mut where_clauses, &mut params, filters);
    params.push(SqlValue::Integer(limit));

    let base_sql = format!(
        "select s.kind, coalesce(s.name,''), c.id, c.external_id, c.name as collection_name, c.kind, count(i.id), coalesce(min(i.created_at),'') as first_seen, coalesce(max(i.created_at),'') as last_seen,
coalesce((select ii.id from items ii where ii.collection_id = c.id and ({live_ii}) order by coalesce(ii.created_at,'') desc, ii.id desc limit 1),''),
coalesce((select ii.raw_path from items ii where ii.collection_id = c.id and ({live_ii}) and coalesce(ii.raw_path,'') != '' order by coalesce(ii.created_at,'') desc, ii.id desc limit 1),''),
coalesce((select ii.raw_ordinal from items ii where ii.collection_id = c.id and ({live_ii}) and ii.raw_ordinal is not null order by coalesce(ii.created_at,'') desc, ii.id desc limit 1),0)
from collections c
join sources s on s.id = c.source_id
join items i on i.collection_id = c.id
where {}
group by c.id, s.kind, s.name, c.external_id, c.name, c.kind
order by last_seen desc, c.name
limit ?",
        where_clauses.join(" and ")
    );
    let sql = format!(
        "with listed as materialized ({base_sql}) select * from listed order by last_seen desc, collection_name"
    );

    let mut out = Vec::new();
    let mut stmt = match conn.prepare(&sql) {
        Ok(s) => s,
        Err(err) if is_deadline_err(&err) => return Ok((out, true)),
        Err(err) => return Err(EvidenceError::Query(err.to_string())),
    };
    let mut rows = match stmt.query(params_from_iter(params)) {
        Ok(r) => r,
        Err(err) if is_deadline_err(&err) => return Ok((out, true)),
        Err(err) => return Err(EvidenceError::Query(err.to_string())),
    };

    let mut base_rows: Vec<(String, SessionResult)> = Vec::new();
    loop {
        match rows.next() {
            Ok(Some(row)) => {
                let collection_id: String = row
                    .get(2)
                    .map_err(|err| EvidenceError::Query(err.to_string()))?;
                let sr = SessionResult {
                    source_kind: row
                        .get(0)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    source_name: row
                        .get(1)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    collection_external_id: row
                        .get(3)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    collection_name: row
                        .get(4)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    collection_kind: row
                        .get(5)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    item_count: row
                        .get(6)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    match_count: 0,
                    first_seen: row
                        .get(7)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    last_seen: row
                        .get(8)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    sample_item_id: row
                        .get(9)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    raw_path: row
                        .get(10)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    raw_ordinal: row
                        .get(11)
                        .map_err(|err| EvidenceError::Query(err.to_string()))?,
                    ..Default::default()
                };
                base_rows.push((collection_id, sr));
            }
            Ok(None) => break,
            Err(err) if is_deadline_err(&err) => return Ok((out, true)),
            Err(err) => return Err(EvidenceError::Query(err.to_string())),
        }
    }
    drop(rows);
    drop(stmt);

    for (collection_id, mut sr) in base_rows {
        if Instant::now() >= deadline {
            return Ok((out, true));
        }
        match add_session_metadata(conn, &mut sr, &collection_id, filters) {
            Ok(()) => {}
            Err(err) if is_deadline_err(&err) => return Ok((out, true)),
            Err(err) => return Err(EvidenceError::Query(err.to_string())),
        }
        match session_preview(conn, &collection_id) {
            Ok(preview) => sr.preview = preview,
            Err(err) if is_deadline_err(&err) => return Ok((out, true)),
            Err(err) => return Err(EvidenceError::Query(err.to_string())),
        }
        if Instant::now() >= deadline {
            return Ok((out, true));
        }
        out.push(sr);
    }

    Ok((out, Instant::now() >= deadline))
}

pub fn search_sessions(
    conn: &Connection,
    query: &str,
    filters: &SessionFilters,
    limit: i64,
) -> Result<Vec<SessionResult>, EvidenceError> {
    let limit = if limit <= 0 || limit > 100 { 20 } else { limit };
    let mut where_clauses = vec![
        "item_fts match ?".to_string(),
        "c.kind in ('agent_session','conversation')".to_string(),
        LIVE_DEFAULT_ITEM_PREDICATE.to_string(),
    ];
    let mut params: Vec<SqlValue> = vec![SqlValue::Text(fts_query(query))];
    append_session_filters(&mut where_clauses, &mut params, filters);
    params.push(SqlValue::Integer(limit * 10));

    let sql = format!(
        "select i.id, s.kind, coalesce(s.name,''), c.id, c.external_id, c.name, c.kind, coalesce(i.created_at,''), coalesce(i.raw_path,''), coalesce(i.raw_ordinal,0), coalesce(snippet(item_fts, 5, '[', ']', '...', 20), ''), bm25(item_fts)
from item_fts
join items i on i.id = item_fts.item_id
join sources s on s.id = i.source_id
join collections c on c.id = i.collection_id
where {}
order by bm25(item_fts), i.created_at desc, i.id
limit ?",
        where_clauses.join(" and ")
    );

    struct Hit {
        item_id: String,
        source_kind: String,
        source_name: String,
        collection_id: String,
        external_id: String,
        name: String,
        kind: String,
        raw_path: String,
        raw_ordinal: i64,
        snippet: String,
    }

    let hits: Vec<Hit> = {
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params_from_iter(params), |row| {
                let _created_at: String = row.get(7)?;
                let _score: f64 = row.get(11)?;
                Ok(Hit {
                    item_id: row.get(0)?,
                    source_kind: row.get(1)?,
                    source_name: row.get(2)?,
                    collection_id: row.get(3)?,
                    external_id: row.get(4)?,
                    name: row.get(5)?,
                    kind: row.get(6)?,
                    raw_path: row.get(8)?,
                    raw_ordinal: row.get(9)?,
                    snippet: row.get(10)?,
                })
            })
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        let mut collected = Vec::new();
        for row in rows {
            collected.push(row.map_err(|err| EvidenceError::Query(err.to_string()))?);
        }
        collected
    };

    let limit_usize = limit as usize;
    let mut grouped: HashMap<String, SessionResult> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    for h in hits {
        let snippet = if stored_item_content_eligible(conn, &h.item_id) {
            h.snippet
        } else {
            String::new()
        };
        if let Some(row) = grouped.get_mut(&h.collection_id) {
            if row.snippet.is_empty() && !snippet.is_empty() {
                row.snippet = snippet;
            }
            row.match_count += 1;
            continue;
        }
        if order.len() >= limit_usize {
            continue;
        }
        let (count, first, last) = session_stats(conn, &h.collection_id)?;
        let mut row = SessionResult {
            source_kind: h.source_kind,
            source_name: h.source_name,
            collection_external_id: h.external_id,
            collection_name: h.name,
            collection_kind: h.kind,
            item_count: count,
            match_count: 1,
            first_seen: first,
            last_seen: last,
            sample_item_id: h.item_id,
            raw_path: h.raw_path,
            raw_ordinal: h.raw_ordinal,
            snippet,
            ..Default::default()
        };
        add_session_metadata(conn, &mut row, &h.collection_id, filters)
            .map_err(|err| EvidenceError::Query(err.to_string()))?;
        row.preview = session_preview(conn, &h.collection_id).unwrap_or_default();
        grouped.insert(h.collection_id.clone(), row);
        order.push(h.collection_id);
    }

    let mut out = Vec::with_capacity(order.len().min(limit_usize));
    for id in order.into_iter().take(limit_usize) {
        if let Some(row) = grouped.remove(&id) {
            out.push(row);
        }
    }
    Ok(out)
}
