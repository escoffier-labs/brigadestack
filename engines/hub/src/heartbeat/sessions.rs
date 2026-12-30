//! Local presence, exact provider links and the read-only cloud projection.
use super::*;
const COLUMNS: &str = "node_id,harness,session_id,repo_identity,identity_scope,repo_label,checkout_path,branch,dirty_paths_json,dirty_truncated,state,started_at,heartbeat_at,ended_at,ttl_seconds,expires_at,cloud_context_json,provider_link_json";
const REX_FIELDS: [&str; 3] = ["rex_session", "rex_block", "rex_server"];
const MAX_REX_CHARS: usize = 256;
pub(super) fn python_only(raw: &Json) -> bool {
    // Python's frozenset membership raises on unhashable actions.
    raw.get("action")
        .is_some_and(|v| v.is_array() || v.is_object())
}
fn required(raw: &Json, field: &str, limit: usize) -> Result<String> {
    let Some(s) = raw
        .get(field)
        .and_then(Json::as_str)
        .filter(|s| !py_trim(s).is_empty())
    else {
        return invalid(&format!(
            "session field '{field}' must be a non-empty string"
        ));
    };
    let s = py_trim(s);
    if controls(s) {
        return Err(error(
            422,
            &format!("session field '{field}' must not contain control characters"),
        ));
    }
    if s.chars().count() > limit {
        return invalid(&format!(
            "session field '{field}' must be at most {limit} characters"
        ));
    }
    Ok(s.into())
}
fn opaque(raw: &Json, field: &str) -> Result<String> {
    let s = required(raw, field, 128)?;
    if !s.as_bytes()[0].is_ascii_alphanumeric()
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
    {
        return invalid(&format!(
            "session field '{field}' must be an opaque identity"
        ));
    }
    Ok(s)
}
struct Request {
    action: String,
    key: Vec<Value>,
    fields: Vec<Value>,
    link: bool,
    rex: Option<String>,
    cloud: Option<super::cloud::CloudContext>,
}
fn validate(raw: &Json, caller: Option<&str>) -> Result<Request> {
    let Some(o) = raw.as_object() else {
        return invalid("session request must be a JSON object");
    };
    let action = raw.get("action").and_then(Json::as_str).unwrap_or("");
    if !matches!(action, "upsert" | "end") {
        return invalid("session field 'action' must be 'upsert' or 'end'");
    }
    let allowed = if action == "end" {
        &[
            "action",
            "harness",
            "session_id",
            "repo_identity",
            "node_id",
        ][..]
    } else {
        &[
            "action",
            "harness",
            "session_id",
            "repo_identity",
            "node_id",
            "identity_scope",
            "repo_label",
            "checkout_path",
            "branch",
            "dirty_paths",
            "dirty_truncated",
            "ttl_seconds",
            "provider_link",
            "cloud_context",
        ][..]
    };
    for key in o.keys() {
        if !(allowed.contains(&key.as_str())
            || action == "upsert" && REX_FIELDS.contains(&key.as_str()))
        {
            return invalid(&format!(
                "session request has unsupported field {}",
                py_repr(key)
            ));
        }
    }
    let node = match caller {
        Some(node) => {
            if o.contains_key("node_id") {
                return invalid("session field 'node_id' is not allowed on node writes");
            }
            node.to_string()
        }
        None => required(raw, "node_id", 128)?,
    };
    // Session identities permit the literal unknown, unlike claims.
    if node.is_empty()
        || !node.as_bytes()[0].is_ascii_alphanumeric()
        || !node
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return invalid("session field 'node_id' is not a valid node identity");
    }
    let cloud = if let Some(raw_cloud) = raw.get("cloud_context") {
        if caller.is_none() {
            return invalid("cloud presence requires node authentication");
        }
        Some(super::cloud::validate_cloud_context(raw_cloud)?)
    } else {
        None
    };
    let harness = opaque(raw, "harness")?;
    let session = opaque(raw, "session_id")?;
    let repo = if cloud.is_some() && raw.get("repo_identity").and_then(Json::as_str) == Some("") {
        String::new()
    } else {
        let r = required(raw, "repo_identity", 512)?;
        if !repo_identity(&r) {
            return invalid("session field 'repo_identity' must be a credential-free identity");
        }
        r
    };
    let key = vec![text(&node), text(&harness), text(&session), text(&repo)];
    if action == "end" {
        return Ok(Request {
            action: action.into(),
            key,
            fields: vec![],
            link: false,
            rex: None,
            cloud: None,
        });
    }
    let scope = required(raw, "identity_scope", 16)?;
    if !matches!(scope.as_str(), "fleet" | "node") {
        return invalid("session field 'identity_scope' must be 'fleet' or 'node'");
    }
    let label = if cloud.is_some() && raw.get("repo_label").and_then(Json::as_str) == Some("") {
        String::new()
    } else {
        required(raw, "repo_label", 256)?
    };
    let checkout_opt =
        if cloud.is_some() && matches!(raw.get("checkout_path"), None | Some(Json::Null)) {
            None
        } else {
            Some(required(raw, "checkout_path", 1024)?)
        };
    let checkout = checkout_opt.as_deref().unwrap_or("").to_string();
    let branch_opt = match raw.get("branch").unwrap_or(&Json::Null) {
        Json::Null => None,
        Json::String(s) if py_trim(s).is_empty() => None,
        Json::String(_) => Some(required(raw, "branch", 256)?),
        _ => return invalid("session field 'branch' must be a string"),
    };
    let branch = branch_opt.as_deref().map_or(Value::Null, text);
    let Some(paths) = raw.get("dirty_paths").and_then(Json::as_array) else {
        return invalid("session field 'dirty_paths' must be an array of strings");
    };
    if paths.len() > 64 {
        return invalid("session field 'dirty_paths' must have at most 64 entries");
    }
    let mut dirty = Vec::new();
    let mut dirty_raw = Vec::new();
    for item in paths {
        let Some(s) = item.as_str().filter(|s| !s.is_empty()) else {
            return invalid("session field 'dirty_paths' must be an array of strings");
        };
        if controls(s) {
            return Err(error(
                422,
                "session field 'dirty_paths' must not contain control characters",
            ));
        }
        let s = s.replace('\\', "/");
        if s.starts_with('/') || s.split('/').any(|p| p == "..") {
            return invalid("session field 'dirty_paths' must be repository-relative Git paths");
        }
        if s.chars().count() > 512 {
            return invalid("session field 'dirty_paths' entries must be at most 512 characters");
        }
        dirty.push(serde_json::to_string(&s).unwrap());
        dirty_raw.push(s);
    }
    let dirty = format!("[{}]", dirty.join(", "));
    if dirty.len() > 32768 {
        return invalid("session field 'dirty_paths' exceeds the encoded size limit");
    }
    let Some(truncated) = raw.get("dirty_truncated").and_then(Json::as_bool) else {
        return invalid("session field 'dirty_truncated' must be a boolean");
    };
    let ttl = raw.get("ttl_seconds").unwrap_or(&Json::Null);
    let ttl = if o.contains_key("ttl_seconds") {
        ttl.as_i64().unwrap_or(0)
    } else {
        900
    };
    if !(120..=3600).contains(&ttl) {
        return invalid("session field 'ttl_seconds' must be an integer from 120 to 3600");
    }
    let mut rex = Vec::new();
    for field in REX_FIELDS {
        let Some(value) = raw.get(field) else {
            continue;
        };
        let Some(s) = value.as_str().filter(|s| !py_trim(s).is_empty()) else {
            return invalid(&format!(
                "session field '{field}' must be a non-empty string"
            ));
        };
        if controls(s) {
            return Err(error(
                422,
                &format!("session field '{field}' must not contain control characters"),
            ));
        }
        if s.chars().count() > MAX_REX_CHARS {
            return invalid(&format!(
                "session field '{field}' must be at most {MAX_REX_CHARS} characters"
            ));
        }
        rex.push((field, quote(s)));
    }
    if let Some(ref c) = cloud {
        super::cloud::validate_session_linkage(
            c,
            &super::cloud::SessionLinkage {
                harness: &harness,
                session_id: &session,
                repo_identity: &repo,
                identity_scope: &scope,
                repo_label: &label,
                checkout_path: checkout_opt.as_deref(),
                branch: branch_opt.as_deref(),
                dirty_paths: &dirty_raw,
                dirty_truncated: truncated,
            },
        )?;
    }
    let link = raw.get("provider_link").unwrap_or(&Json::Null);
    let link = if link.is_null() {
        Value::Null
    } else {
        if harness != "t3"
            || link.as_object().is_none_or(|o| {
                o.len() != 2 || !o.contains_key("harness") || !o.contains_key("session_id")
            })
            || !matches!(link["harness"].as_str(), Some("claude" | "codex"))
        {
            return invalid(
                "session provider_link must identify a Claude or Codex session observed by T3",
            );
        }
        let id = match opaque(link, "session_id") {
            Ok(s) => s,
            Err(Error::Refusal(r)) => {
                return Err(Error::Refusal(Reply {
                    status: r.status,
                    body: r.body.replace("'session_id'", "'provider_link.session_id'"),
                }));
            }
            Err(e) => return Err(e),
        };
        text(&object(&[
            ("harness", quote(link["harness"].as_str().unwrap())),
            ("session_id", quote(&id)),
        ]))
    };
    Ok(Request {
        action: action.into(),
        key,
        fields: vec![
            text(&scope),
            text(&label),
            text(&checkout),
            branch,
            text(&dirty),
            Value::Integer(i64::from(truncated)),
            Value::Integer(ttl),
            link,
        ],
        link: o.contains_key("provider_link"),
        rex: (!rex.is_empty()).then(|| object(&rex)),
        cloud,
    })
}
fn payload(row: &[Value], now: f64) -> Option<String> {
    let names = [
        "node_id",
        "harness",
        "session_id",
        "repo_identity",
        "identity_scope",
        "repo_label",
        "checkout_path",
        "branch",
        "dirty_paths",
        "dirty_truncated",
        "state",
        "started_at",
        "heartbeat_at",
        "ended_at",
        "ttl_seconds",
        "expires_at",
    ];
    let mut fields: Vec<(&str, String)> = names
        .iter()
        .zip(row)
        .map(|(k, v)| (*k, sql_json(v)))
        .collect();
    let dirty = stored_json(string(&row[8]))?;
    let dirty = if dirty.is_array() { dirty } else { json!([]) };
    fields[8].1 = json_wire(&dirty);
    fields[9].1 = (row[9] != Value::Integer(0)).to_string();
    if row[17] != Value::Null {
        fields.push(("provider_link", json_wire(&stored_json(string(&row[17]))?)));
    }
    if row[18] != Value::Null {
        let rex = stored_json(string(&row[18]))?;
        let rex = rex.as_object()?;
        for field in REX_FIELDS {
            if let Some(value) = rex.get(field) {
                fields.push((field, quote(value.as_str()?)));
            }
        }
    }
    if row[16] != Value::Null {
        let raw_ctx = string(&row[16]);
        if brigade_hub::cold::contains_oversized_int(raw_ctx.as_bytes()) {
            return None;
        }
        let parsed = brigade_hub::policy::parse_json(raw_ctx).ok()?;
        let context = brigade_hub::cold::dedup_pyvalue(&parsed);
        let is_v2 = context.as_object().is_some_and(|entries| {
            entries.iter().any(|(k, v)| {
                k == "version"
                    && matches!(
                        v,
                        brigade_hub::policy::PyValue::Int(2)
                            | brigade_hub::policy::PyValue::UInt(2)
                    )
            })
        });
        fields.push(("cloud_context", context.to_json()));
        if is_v2 {
            fields.push(("evidence_verification", quote("reported-unverified")));
        }
        fields[6].1 = "null".into();
        if string(&row[3]).is_empty() {
            fields[3].1 = "null".into();
        }
        fields.push(("provider_lifecycle", quote("unobserved")));
        fields.push(("inventory_coverage", quote("explicitly-reported-sessions")));
        let expires = match row[15] {
            Value::Real(f) => f,
            Value::Integer(i) => i as f64,
            _ => 0.0,
        };
        fields.push((
            "presence_state",
            quote(if string(&row[10]) == "active" && expires > now {
                "active"
            } else {
                "stale"
            }),
        ));
    }
    Some(object(&fields))
}

const DEFAULT_PAGE_SIZE: usize = 100;
const T3_STALE_AFTER_SECONDS: i64 = 300;

fn t3_is_fresh(last_success: &Value, now_us: i64) -> Option<bool> {
    let Value::Text(s) = last_success else {
        return Some(false);
    };
    if s.is_empty() {
        return Some(false);
    }
    let normalized = if s.contains('Z') {
        std::borrow::Cow::Owned(s.replace('Z', "+00:00"))
    } else {
        std::borrow::Cow::Borrowed(s.as_str())
    };
    if let Some((stamp_us, true)) = brigade_hub::worklore::parse_datetime_with_tz(&normalized) {
        return Some(now_us - stamp_us < T3_STALE_AFTER_SECONDS * 1_000_000);
    }
    // If the timestamp looks like a naive ISO datetime (no timezone), Python's
    // `.astimezone(timezone.utc)` uses the process's local timezone; delegate to Python.
    if s.len() >= 10 && s.as_bytes()[..4].iter().all(u8::is_ascii_digit) && s.as_bytes()[4] == b'-'
    {
        return None;
    }
    Some(false)
}

/// Port of `fleet_hub_api_http` `GET /sessions` + `fleet_t3_health.unknown_view`.
/// Returns `Ok(None)` when pagination is needed (> 100 rows) or stored rows
/// require Python compatibility handling.
pub(super) fn list(tx: &dyn ReadTx, include_all: bool, now: f64) -> Result<Option<Reply>> {
    let build_sql = |rex_column: &str| {
        format!(
            "SELECT {COLUMNS},{rex_column} FROM interactive_sessions AS observer \
             WHERE (? = 1 OR (state = 'active' AND expires_at > ?)) \
             AND NOT ( \
                 observer.harness = 't3' AND provider_link_json IS NOT NULL \
                 AND observer.state = 'active' AND observer.expires_at > ? \
                 AND EXISTS ( \
                     SELECT 1 FROM interactive_sessions AS provider \
                     WHERE observer.node_id = provider.node_id \
                     AND CAST(json_extract(observer.provider_link_json, '$.harness') AS TEXT) = provider.harness \
                     AND CAST(json_extract(observer.provider_link_json, '$.session_id') AS TEXT) = provider.session_id \
                     AND provider.checkout_path = observer.checkout_path \
                     AND provider.state = 'active' AND provider.expires_at > ? \
                 ) \
             ) \
             ORDER BY node_id, harness, session_id, repo_identity \
             LIMIT ?",
        )
    };
    let params = [
        Value::Integer(i64::from(include_all)),
        Value::Real(now),
        Value::Real(now),
        Value::Real(now),
        Value::Integer((DEFAULT_PAGE_SIZE + 1) as i64),
    ];
    let rows = match tx.query(&build_sql("rex_metadata_json"), &params) {
        Ok(rows) => rows,
        Err(rusqlite::Error::SqliteFailure(_, Some(ref msg)))
            if msg.contains("no such column: rex_metadata_json") =>
        {
            tx.query(&build_sql("NULL"), &params)?
        }
        Err(err) => return Err(err.into()),
    };
    if rows.len() > DEFAULT_PAGE_SIZE {
        return Ok(None);
    }
    let mut sessions = Vec::with_capacity(rows.len());
    for row in &rows {
        let Some(item) = payload(row, now) else {
            return Ok(None);
        };
        sessions.push(item);
    }
    // `fleet_t3_health.unknown_view`: classify nodes from optional `fleet_t3_observations`.
    let has_t3 = !tx
        .query(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fleet_t3_observations'",
            &[],
        )?
        .is_empty();
    let mut fields = vec![("sessions", array(sessions))];
    if !has_t3 {
        fields.push(("nodes_unknown", "[]".into()));
    } else {
        match tx.query(
            "SELECT node_id, last_success_at FROM fleet_t3_observations",
            &[],
        ) {
            Ok(obs_rows) => {
                let now_us = (now * 1_000_000.0).round() as i64;
                let mut stale = std::collections::BTreeSet::new();
                for row in &obs_rows {
                    let Some(fresh) = t3_is_fresh(&row[1], now_us) else {
                        return Ok(None);
                    };
                    if !fresh {
                        let node_id = match &row[0] {
                            Value::Text(s) => s.clone(),
                            Value::Integer(i) => i.to_string(),
                            Value::Real(f) => py_float(*f),
                            Value::Null => "None".into(),
                            Value::Blob(_) => return Ok(None),
                        };
                        stale.insert(node_id);
                    }
                }
                fields.push(("nodes_unknown", array(stale.iter().map(|n| quote(n)))));
            }
            Err(_) => {
                fields.push(("nodes_unknown", "[]".into()));
                fields.push(("nodes_unknown_error", "true".into()));
            }
        }
    }
    Ok(Some(Reply::new(200, &fields)))
}
fn fetch(tx: &(impl ReadTx + ?Sized), key: &[Value], now: f64, has_rex: bool) -> Result<String> {
    let rex_column = if has_rex { "rex_metadata_json" } else { "NULL" };
    let rows = tx.query(&format!("SELECT {COLUMNS},{rex_column} FROM interactive_sessions WHERE node_id=? AND harness=? AND session_id=? AND repo_identity=?"),key)?;
    rows.first().map_or_else(
        || Ok("null".into()),
        |r| payload(r, now).ok_or(Error::Python),
    )
}
pub(super) fn store(tx: &dyn WriteTx, raw: &Json, caller: Option<&str>, now: f64) -> Result<Reply> {
    let r = validate(raw, caller)?;
    // Python repairs existing v51 databases. External upstreams can still
    // have the legacy layout, so check inside the same transaction as the write.
    let columns = tx.query(
        "SELECT 1 FROM pragma_table_info('interactive_sessions') WHERE name='rex_metadata_json'",
        &[],
    )?;
    let has_rex = !columns.is_empty();
    if !has_rex && r.rex.is_some() {
        return Err(error(
            503,
            "session Rex metadata requires the Python hub schema repair",
        ));
    }
    let rex_column = if has_rex { "rex_metadata_json" } else { "NULL" };
    if r.action == "end" {
        let prior = tx.query(
            "SELECT cloud_context_json FROM interactive_sessions WHERE node_id=? AND harness=? AND session_id=? AND repo_identity=?",
            &r.key,
        )?;
        if prior.iter().any(|row| row[0] != Value::Null) {
            return invalid("cloud provider lifecycle is unobserved; end is unsupported");
        }
        let stamp = text(&iso(now));
        let mut params = vec![stamp.clone(), stamp];
        params.extend(r.key.clone());
        tx.execute("UPDATE interactive_sessions SET state='ended',ended_at=COALESCE(ended_at,?),heartbeat_at=? WHERE node_id=? AND harness=? AND session_id=? AND repo_identity=?",&params)?;
        return Ok(Reply::new(
            200,
            &[("session", fetch(tx, &r.key, now, has_rex)?)],
        ));
    }

    let rows = tx.query(
        &format!(
            "SELECT {COLUMNS},{rex_column} FROM interactive_sessions WHERE node_id=? AND harness=? AND session_id=?"
        ),
        &r.key[..3],
    )?;
    let ttl = match r.fields[6] {
        Value::Integer(i) => i,
        _ => unreachable!(),
    };
    for row in &rows {
        let prior = match &row[16] {
            Value::Null => None,
            Value::Text(s) => Some(serde_json::from_str::<Json>(s).map_err(|_| Error::Python)?),
            _ => return Err(Error::Python),
        };
        match (&prior, &r.cloud) {
            (None, None) => continue,
            (None, Some(_)) | (Some(_), None) => {
                return invalid("session cloud linkage cannot change");
            }
            (Some(prior_ctx), Some(cloud)) => {
                let linkage = [
                    "version",
                    "provider",
                    "agent_label",
                    "parent_session_id",
                    "work_id",
                    "source",
                    "source_scope",
                    "coverage",
                ];
                if string(&row[3]) != string(&r.key[3])
                    || linkage
                        .iter()
                        .any(|k| prior_ctx.get(*k) != cloud.value.get(*k))
                {
                    return invalid("session cloud linkage cannot change");
                }
                let prior_seq = prior_ctx
                    .get("sequence")
                    .and_then(Json::as_i64)
                    .ok_or(Error::Python)?;
                if cloud.sequence < prior_seq {
                    return invalid("cloud report sequence is stale");
                }
                if cloud.sequence == prior_seq {
                    let prior_ttl = match row[14] {
                        Value::Integer(i) => i,
                        _ => -1,
                    };
                    if *prior_ctx != cloud.value || prior_ttl != ttl {
                        return invalid("cloud report sequence conflicts");
                    }
                    // Idempotent replay: do not extend TTL or touch the row.
                    let existing = payload(row, now).ok_or(Error::Python)?;
                    return Ok(Reply::new(200, &[("session", existing)]));
                }
                let prior_obs = prior_ctx
                    .get("observed_at")
                    .and_then(Json::as_str)
                    .ok_or(Error::Python)?;
                if cloud.observed_at.as_str() < prior_obs {
                    return invalid("cloud observation is stale");
                }
            }
        }
    }

    let mut expires_at = now + ttl as f64;
    if let Some(ref cloud) = r.cloud {
        // `_validate_parent_chain`: check reporter-scoped parent links inside the transaction.
        let mut parent = cloud.parent_session_id.clone();
        let mut seen = std::collections::HashSet::new();
        seen.insert(string(&r.key[2]).to_string());
        for _ in 0..64 {
            let Some(ref p) = parent else {
                break;
            };
            if seen.contains(p) {
                return invalid("cloud parent cycle refused");
            }
            seen.insert(p.clone());
            let prows = tx.query(
                "SELECT cloud_context_json FROM interactive_sessions WHERE node_id=? AND harness=? AND session_id=? LIMIT 2",
                &[r.key[0].clone(), r.key[1].clone(), text(p)],
            )?;
            if prows.is_empty() || prows[0][0] == Value::Null {
                parent = None;
                break;
            }
            if prows.len() != 1 {
                return invalid("cloud parent reference is ambiguous");
            }
            let pctx =
                serde_json::from_str::<Json>(string(&prows[0][0])).map_err(|_| Error::Python)?;
            parent = pctx
                .get("parent_session_id")
                .and_then(Json::as_str)
                .map(ToOwned::to_owned);
        }
        if parent.is_some() {
            return invalid("cloud parent traversal exceeds bound");
        }
        if cloud.observed_epoch > now + 60.0 {
            return invalid("cloud observation is in the future");
        }
        expires_at = now.min(cloud.observed_epoch) + ttl as f64;
    }

    let stamp = text(&iso(now));
    if matches!(string(&r.key[1]), "claude" | "codex") {
        let mut params = vec![stamp.clone()];
        params.extend(r.key.clone());
        tx.execute("UPDATE interactive_sessions SET state='ended',ended_at=? WHERE node_id=? AND harness=? AND session_id=? AND repo_identity!=? AND state='active'",&params)?;
    }
    let mut params = r.key.clone();
    params.extend(r.fields[..6].iter().cloned());
    let cloud_val = r
        .cloud
        .as_ref()
        .map_or(Value::Null, |c| Value::Text(c.sorted_json.clone()));
    params.extend([
        stamp.clone(),
        stamp,
        r.fields[6].clone(),
        Value::Real(expires_at),
        cloud_val,
        r.fields[7].clone(),
    ]);
    let (column, placeholder, assignment) = if has_rex {
        params.push(r.rex.map_or(Value::Null, Value::Text));
        (
            ",rex_metadata_json",
            ",?",
            ",rex_metadata_json=excluded.rex_metadata_json",
        )
    } else {
        ("", "", "")
    };
    params.extend([Value::Real(now), Value::Integer(i64::from(r.link))]);
    tx.execute(
        &format!("INSERT INTO interactive_sessions ({COLUMNS}{column})
            VALUES (?,?,?,?,?,?,?,?,?,?,'active',?,?,NULL,?,?,?,?{placeholder})
            ON CONFLICT(node_id,harness,session_id,repo_identity) DO UPDATE SET
            identity_scope=excluded.identity_scope, repo_label=excluded.repo_label,
            checkout_path=excluded.checkout_path, branch=excluded.branch,
            dirty_paths_json=excluded.dirty_paths_json, dirty_truncated=excluded.dirty_truncated,
            state='active', started_at=CASE
                WHEN interactive_sessions.state='active' AND interactive_sessions.expires_at>?
                THEN interactive_sessions.started_at ELSE excluded.started_at END,
            heartbeat_at=excluded.heartbeat_at, ended_at=NULL, ttl_seconds=excluded.ttl_seconds,
            expires_at=excluded.expires_at, cloud_context_json=excluded.cloud_context_json, provider_link_json=CASE
                WHEN ? THEN excluded.provider_link_json ELSE interactive_sessions.provider_link_json END{assignment}"),
        &params,
    )?;
    Ok(Reply::new(
        200,
        &[("session", fetch(tx, &r.key, now, has_rex)?)],
    ))
}
