//! Event validation and deduplicated insertion, with atomic outbox writes.
use super::*;
const FIELDS: [(&str, usize); 10] = [
    ("node_id", 128),
    ("run_id", 16384),
    ("state", 128),
    ("ts", 64),
    ("digest", 128),
    ("repo", 1024),
    ("seat", 512),
    ("harness", 512),
    ("capability_fingerprint", 128),
    ("repo_identity", 512),
];
const CONTEXT_SCHEMA: &str = "brigade.t3_execution_context.v1";
const CONTEXT_FIELDS: [&str; 11] = [
    "schema",
    "request_id",
    "thread_id",
    "turn_ref",
    "controller_id",
    "origin_node",
    "target_host",
    "work_id",
    "issue_url",
    "initiator",
    "policy",
];
const CONTEXT_TEXT_FIELDS: [&str; 7] = [
    "request_id",
    "thread_id",
    "turn_ref",
    "controller_id",
    "origin_node",
    "target_host",
    "work_id",
];
const CONTEXT_INITIATOR_FIELDS: [&str; 2] = ["kind", "label"];
const CONTEXT_INITIATOR_KINDS: [&str; 4] = ["agent", "harness", "human", "unknown"];
const CONTEXT_POLICY_FIELDS: [&str; 4] = [
    "session_id",
    "decision_id",
    "reservation_id",
    "delegation_id",
];
const MAX_CONTEXT_BYTES: usize = 4096;
const MAX_CONTEXT_TEXT_CHARS: usize = 128;
const MAX_CONTEXT_URL_CHARS: usize = 512;

fn is_neg_zero(v: &Json) -> bool {
    v.as_i64().is_none()
        && v.as_u64().is_none()
        && v.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative())
}

/// Minimal RFC 8259 scanner to distinguish JSON integer `-0` (which serde_json
/// parses as `-0.0` f64, while Python parses it as `int(0)`) from float `-0.0`.
/// Only called when serde_json already parsed the body and produced `-0.0` for
/// `sequence` or `exit_status`.
fn scan_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn scan_string(b: &[u8], i: &mut usize) -> Option<String> {
    if b.get(*i) != Some(&b'"') {
        return None;
    }
    let start = *i;
    *i += 1;
    while *i < b.len() {
        match b[*i] {
            b'\\' => *i += 2,
            b'"' => {
                *i += 1;
                return serde_json::from_slice::<String>(&b[start..*i]).ok();
            }
            _ => *i += 1,
        }
    }
    None
}

fn skip_value(b: &[u8], i: &mut usize) -> Option<()> {
    scan_ws(b, i);
    match *b.get(*i)? {
        b'"' => {
            scan_string(b, i)?;
        }
        b'{' => {
            *i += 1;
            scan_ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Some(());
            }
            loop {
                scan_ws(b, i);
                scan_string(b, i)?;
                scan_ws(b, i);
                if b.get(*i) != Some(&b':') {
                    return None;
                }
                *i += 1;
                skip_value(b, i)?;
                scan_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            *i += 1;
            scan_ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Some(());
            }
            loop {
                skip_value(b, i)?;
                scan_ws(b, i);
                match *b.get(*i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        break;
                    }
                    _ => return None,
                }
            }
        }
        _ => {
            while *i < b.len()
                && !matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}' | b']')
            {
                *i += 1;
            }
        }
    }
    Some(())
}

fn scan_event_neg_zero(b: &[u8], i: &mut usize) -> Option<(bool, bool)> {
    scan_ws(b, i);
    if b.get(*i) != Some(&b'{') {
        skip_value(b, i)?;
        return Some((false, false));
    }
    *i += 1;
    let (mut seq_int_neg0, mut exit_int_neg0) = (false, false);
    scan_ws(b, i);
    if b.get(*i) == Some(&b'}') {
        *i += 1;
        return Some((false, false));
    }
    loop {
        scan_ws(b, i);
        let key = scan_string(b, i)?;
        scan_ws(b, i);
        if b.get(*i) != Some(&b':') {
            return None;
        }
        *i += 1;
        scan_ws(b, i);
        let val_start = *i;
        skip_value(b, i)?;
        let token = &b[val_start..*i];
        if key == "sequence" {
            seq_int_neg0 = token == b"-0";
        } else if key == "exit_status" {
            exit_int_neg0 = token == b"-0";
        }
        scan_ws(b, i);
        match *b.get(*i)? {
            b',' => *i += 1,
            b'}' => {
                *i += 1;
                break;
            }
            _ => return None,
        }
    }
    Some((seq_int_neg0, exit_int_neg0))
}

/// Distinguish JSON integer `-0` (which serde_json parses as `-0.0` f64, while
/// Python parses it as `int(0)`) from float `-0.0`. Returns `false` if the raw
/// body cannot be scanned so the caller falls back to Python.
pub(super) fn normalize_raw_numbers(body: &[u8], raw: &mut Json) -> bool {
    let needs = |e: &Json| {
        ["sequence", "exit_status"]
            .iter()
            .any(|field| e.get(*field).is_some_and(is_neg_zero))
    };
    let any_needed = raw
        .as_array()
        .map_or_else(|| needs(raw), |a| a.iter().any(needs));
    if !any_needed {
        return true;
    }
    let mut i = 0;
    scan_ws(body, &mut i);
    let apply = |obj: &mut Json, (seq_z, exit_z): (bool, bool)| {
        if let Some(ro) = obj.as_object_mut() {
            if seq_z && ro.get("sequence").is_some_and(is_neg_zero) {
                ro.insert("sequence".to_string(), Json::from(0i64));
            }
            if exit_z && ro.get("exit_status").is_some_and(is_neg_zero) {
                ro.insert("exit_status".to_string(), Json::from(0i64));
            }
        }
    };
    match raw {
        Json::Array(ra) => {
            if body.get(i) != Some(&b'[') {
                return false;
            }
            i += 1;
            for item in ra.iter_mut() {
                let Some(flags) = scan_event_neg_zero(body, &mut i) else {
                    return false;
                };
                apply(item, flags);
                scan_ws(body, &mut i);
                if body.get(i) == Some(&b',') {
                    i += 1;
                }
            }
            true
        }
        other => {
            let Some(flags) = scan_event_neg_zero(body, &mut i) else {
                return false;
            };
            apply(other, flags);
            true
        }
    }
}

pub(super) fn python_only(raw: &Json) -> bool {
    // Only oversized non-negative `sequence` integers (> i64::MAX) remain on
    // Python, because Python's validator accepts arbitrary-precision ints and
    // lets sqlite3 raise OverflowError.
    let check = |e: &Json| {
        e.get("sequence").is_some_and(|v| {
            v.as_u64().is_some_and(|u| u > i64::MAX as u64)
                || (v.as_i64().is_none()
                    && v.as_u64().is_none()
                    && v.as_f64().is_some_and(|f| f >= 9223372036854775808.0))
        })
    };
    raw.as_array()
        .map_or_else(|| check(raw), |a| a.iter().any(check))
}
fn validate(raw: &Json) -> Result<Vec<Value>> {
    if !raw.is_object() {
        return invalid("event must be a JSON object");
    }
    let mut fields = Vec::new();
    for (i, (name, limit)) in FIELDS[..10].iter().enumerate() {
        // Python validates sequence between ts and digest.
        if i == 4 {
            let Some(_) = raw.get("sequence").and_then(Json::as_u64) else {
                return invalid("event field 'sequence' must be a non-negative integer");
            };
        }
        let val = raw.get(*name).and_then(Json::as_str);
        if i < 5 && val.is_none_or(|s| py_trim(s).is_empty()) {
            return invalid(&format!("event field '{name}' must be a non-empty string"));
        }
        if let Some(s) = val {
            if s.chars().count() > *limit {
                return Err(error(
                    422,
                    &format!("event field '{name}' must be at most {limit} characters"),
                ));
            }
            if controls(s) {
                return Err(error(
                    422,
                    &format!("event field '{name}' must not contain control characters"),
                ));
            }
        }
        let val = val.filter(|s| !py_trim(s).is_empty());
        let val = if *name == "repo_identity" {
            val.map(py_trim)
        } else {
            val
        };
        if *name == "repo_identity" && val.is_some_and(|s| !repo_identity(s)) {
            return invalid("event field 'repo_identity' must be a credential-free identity");
        }
        fields.push(val.map(text).unwrap_or(Value::Null));
    }
    let exit = raw.get("exit_status").unwrap_or(&Json::Null);
    if !exit.is_null() && exit.as_i64().is_none() {
        return invalid("event field 'exit_status' must be a signed 64-bit integer");
    }
    let context = match raw.get("context") {
        None | Some(Json::Null) => Value::Null,
        Some(ctx) => text(&validate_context(ctx)?),
    };
    // SQL order: node,run,sequence,digest,repo,seat,harness,state,ts,exit,cap,identity,context.
    Ok(vec![
        fields[0].clone(),
        fields[1].clone(),
        Value::Integer(raw["sequence"].as_u64().unwrap() as i64),
        fields[4].clone(),
        fields[5].clone(),
        fields[6].clone(),
        fields[7].clone(),
        fields[2].clone(),
        fields[3].clone(),
        exit.as_i64().map(Value::Integer).unwrap_or(Value::Null),
        fields[8].clone(),
        fields[9].clone(),
        context,
    ])
}
pub(super) fn store(
    tx: &dyn WriteTx,
    raw: &Json,
    caller: Option<&str>,
    now: f64,
    seed: &str,
    route: &Heartbeat,
) -> Result<Reply> {
    let items: Vec<&Json> = match raw {
        Json::Object(_) => vec![raw],
        Json::Array(a) => a.iter().collect(),
        _ => return invalid("body must be an event object or array of events"),
    };
    if items.len() > 1000 {
        return invalid("too many events in one POST (max 1000)");
    }
    let events = items
        .into_iter()
        .map(validate)
        .collect::<Result<Vec<_>>>()?;
    for e in &events {
        if let Some(caller) = caller {
            let node = string(&e[0]);
            if node != caller {
                return Err(error(
                    403,
                    &format!(
                        "event node_id {} does not match the caller's node token ({caller})",
                        py_repr(node)
                    ),
                ));
            }
            if string(&e[6]) == "grokbot" {
                return invalid(
                    "event field 'harness' is reserved for hub-owned grokbot lifecycle",
                );
            }
        }
    }
    let mut accepted = 0;
    let total = events.len();
    for (index, mut e) in events.into_iter().enumerate() {
        e.push(text(&iso(now)));
        let changed = tx.execute("INSERT OR IGNORE INTO events (node_id,run_id,sequence,digest,repo,seat,harness,state,ts,exit_status,capability_fingerprint,repo_identity,context,received_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", &e)?;
        accepted += changed;
        if changed != 0 && string(&e[7]) == "run.failed" && route.events {
            failed(tx, &e, seed, index, route)?;
        }
    }
    Ok(Reply::new(
        200,
        &[
            ("accepted", accepted.to_string()),
            ("duplicate", (total - accepted).to_string()),
        ],
    ))
}
fn failed(
    tx: &dyn WriteTx,
    e: &[Value],
    seed: &str,
    index: usize,
    route: &Heartbeat,
) -> Result<()> {
    let now = route
        .clock
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0 && *v < 253402300799.0)
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs_f64()
        });
    let node = string(&e[0]);
    if tx.query("SELECT 1 FROM fleet_event_subscriptions WHERE name='run.failed' AND (expires_at IS NULL OR expires_at>?) LIMIT 1", &[Value::Real(now)])?.is_empty() { return Ok(()); }
    if matches!(tx.query("SELECT COUNT(*) FROM fleet_events WHERE name='run.failed' AND producer=? AND created_at>?", &[text(node), Value::Real(now-3600.0)])?.first().map(|r| &r[0]),Some(Value::Integer(n)) if *n>=120)
    {
        return Ok(());
    }
    let mut data = vec![("node_id", quote(node)), ("run_id", sql_json(&e[1]))];
    if e[9] != Value::Null {
        data.push(("exit_status", sql_json(&e[9])));
    }
    let ts = string(&e[8]);
    if (10..=40).contains(&ts.len())
        && ts.as_bytes()[0].is_ascii_digit()
        && ts
            .bytes()
            .all(|b| b.is_ascii_digit() || b"T:.+Z-".contains(&b))
    {
        data.push(("failed_at", quote(ts)));
    }
    // Python's compact encoder, preserving field order.
    let data = format!(
        "{{{}}}",
        data.iter()
            .map(|(k, v)| format!("{}:{v}", quote(k)))
            .collect::<Vec<_>>()
            .join(",")
    );
    tx.execute("INSERT OR IGNORE INTO fleet_events(event_id,name,subject,producer,data,created_at) VALUES(?,'run.failed',?,?,?,?)", &[text(&format!("evt_{}", &digest(&format!("{seed}:{index}"))[..32])),text(node),text(node),text(&data),Value::Real(now)])?;
    Ok(())
}

fn context_object<'a>(
    raw: &'a Json,
    allowed: &[&str],
) -> Result<&'a serde_json::Map<String, Json>> {
    let Some(map) = raw.as_object() else {
        return Err(error(
            422,
            "execution context requires a closed JSON object",
        ));
    };
    if map.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(error(
            422,
            "execution context requires a closed JSON object",
        ));
    }
    Ok(map)
}

fn is_github_issue_url(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("https://github.com/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(owner), Some(repo), Some(kind), Some(num), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    let valid_slug = |seg: &str| {
        let b = seg.as_bytes();
        !b.is_empty()
            && b[0].is_ascii_alphanumeric()
            && b.iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
    };
    valid_slug(owner)
        && valid_slug(repo)
        && matches!(kind, "issues" | "pull")
        && !num.is_empty()
        && matches!(num.as_bytes()[0], b'1'..=b'9')
        && num.bytes().all(|c| c.is_ascii_digit())
}

fn context_text(raw: &Json, url: bool) -> Result<String> {
    let limit = if url {
        MAX_CONTEXT_URL_CHARS
    } else {
        MAX_CONTEXT_TEXT_CHARS
    };
    let Some(s) = raw.as_str() else {
        return Err(error(
            422,
            "execution context strings must be printable and bounded",
        ));
    };
    if s.chars().count() > limit
        || (!s.is_empty() && !s.chars().all(brigade_hub::memory::text::is_printable))
    {
        return Err(error(
            422,
            "execution context strings must be printable and bounded",
        ));
    }
    if contains_credential(s) || contains_context_secret(s) {
        return Err(error(422, "execution context must not contain credentials"));
    }
    if url {
        if !is_github_issue_url(s) {
            return Err(error(
                422,
                "execution context issue_url requires a canonical GitHub issue or pull URL",
            ));
        }
        return Ok(s.to_string());
    }
    if s.contains(['/', '\\', '%']) || s.starts_with("op:") {
        return Err(error(
            422,
            "execution context must not contain paths or encoded data",
        ));
    }
    Ok(s.to_string())
}

/// Port of `fleet_execution_context.validate_context` + `serialize_context`.
fn validate_context(raw: &Json) -> Result<String> {
    let obj = context_object(raw, &CONTEXT_FIELDS)?;
    if obj.get("schema").and_then(Json::as_str) != Some(CONTEXT_SCHEMA) {
        return Err(error(
            422,
            "execution context requires brigade.t3_execution_context.v1",
        ));
    }
    let mut out = serde_json::Map::new();
    out.insert(
        "schema".to_string(),
        Json::String(CONTEXT_SCHEMA.to_string()),
    );
    for field in CONTEXT_TEXT_FIELDS {
        if let Some(val) = obj.get(field) {
            out.insert(field.to_string(), Json::String(context_text(val, false)?));
        }
    }
    if let Some(val) = obj.get("issue_url") {
        out.insert(
            "issue_url".to_string(),
            Json::String(context_text(val, true)?),
        );
    }
    if let Some(val) = obj.get("initiator") {
        let init_obj = context_object(val, &CONTEXT_INITIATOR_FIELDS)?;
        let mut init = serde_json::Map::new();
        for (k, v) in init_obj {
            init.insert(k.clone(), Json::String(context_text(v, false)?));
        }
        if let Some(kind) = init.get("kind").and_then(Json::as_str) {
            if !CONTEXT_INITIATOR_KINDS.contains(&kind) {
                return Err(error(422, "execution context initiator kind is invalid"));
            }
        }
        out.insert("initiator".to_string(), Json::Object(init));
    }
    if let Some(val) = obj.get("policy") {
        let pol_obj = context_object(val, &CONTEXT_POLICY_FIELDS)?;
        let mut pol = serde_json::Map::new();
        for (k, v) in pol_obj {
            pol.insert(k.clone(), Json::String(context_text(v, false)?));
        }
        out.insert("policy".to_string(), Json::Object(pol));
    }
    let serialized = serde_json::to_string(&Json::Object(out))
        .map_err(|_| error(422, "execution context requires a closed JSON object"))?;
    if serialized.len() > MAX_CONTEXT_BYTES {
        return Err(error(422, "execution context exceeds 4096 bytes"));
    }
    Ok(serialized)
}

fn run_len(bytes: &[u8], start: usize, pred: impl Fn(u8) -> bool) -> usize {
    bytes[start..].iter().take_while(|&&b| pred(b)).count()
}

fn is_word_char(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn word_boundary_before(s: &str, idx: usize) -> bool {
    s[..idx]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c))
}

fn word_boundary_after(s: &str, idx: usize) -> bool {
    s[idx..].chars().next().is_none_or(|c| !is_word_char(c))
}

fn eq_ignore_ascii(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.len() >= needle.len() && bytes[..needle.len()].eq_ignore_ascii_case(needle)
}

fn jwt_like(bytes: &[u8], start: usize) -> bool {
    let seg = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let n1 = run_len(bytes, start, seg);
    if n1 < 8 {
        return false;
    }
    let p1 = start + n1;
    if bytes.get(p1) != Some(&b'.') {
        return false;
    }
    let n2 = run_len(bytes, p1 + 1, seg);
    if n2 < 8 {
        return false;
    }
    let p2 = p1 + 1 + n2;
    bytes.get(p2) == Some(&b'.') && run_len(bytes, p2 + 1, seg) >= 8
}

/// Port of `fleet_execution_context._SECRET`:
/// `(?i)(?:token|secret|password|passwd|api[_-]?key|credential)\s*[:=]|\b(?:bearer|basic)\s+\S|\b(?:authorization|cookie)\s*:`
fn contains_context_secret(value: &str) -> bool {
    let bytes = value.as_bytes();
    for (index, _) in value.char_indices() {
        let rest = &bytes[index..];
        for kw in [
            &b"token"[..],
            b"secret",
            b"password",
            b"passwd",
            b"api_key",
            b"api-key",
            b"apikey",
            b"credential",
        ] {
            if eq_ignore_ascii(rest, kw) {
                let tail = &value[index + kw.len()..];
                if let Some(ch) = tail.chars().find(|c| !c.is_whitespace()) {
                    if matches!(ch, ':' | '=') {
                        return true;
                    }
                }
            }
        }
        if word_boundary_before(value, index) {
            for kw in [&b"bearer"[..], b"basic"] {
                if eq_ignore_ascii(rest, kw) {
                    let tail = &value[index + kw.len()..];
                    let mut chars = tail.chars();
                    if chars.next().is_some_and(char::is_whitespace)
                        && chars.any(|c| !c.is_whitespace())
                    {
                        return true;
                    }
                }
            }
            for kw in [&b"authorization"[..], b"cookie"] {
                if eq_ignore_ascii(rest, kw) {
                    let tail = &value[index + kw.len()..];
                    if tail.chars().find(|c| !c.is_whitespace()) == Some(':') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Port of `worklore_validate.contains_credential` (all 12 patterns).
fn contains_credential(value: &str) -> bool {
    let bytes = value.as_bytes();
    let len = bytes.len();
    for (index, _) in value.char_indices() {
        let rest = &bytes[index..];
        if rest.len() >= 4
            && rest[0] == b'g'
            && rest[1] == b'h'
            && matches!(rest[2], b'p' | b'o' | b'u' | b's' | b'r')
            && rest[3] == b'_'
            && run_len(bytes, index + 4, |b| b.is_ascii_alphanumeric()) >= 16
        {
            return true;
        }
        if rest.starts_with(b"github_pat_")
            && run_len(bytes, index + 11, |b| {
                b.is_ascii_alphanumeric() || b == b'_'
            }) >= 20
        {
            return true;
        }
        if rest.len() >= 5
            && rest.starts_with(b"xox")
            && matches!(rest[3], b'a' | b'b' | b'o' | b'p' | b's' | b'r')
            && rest[4] == b'-'
            && run_len(bytes, index + 5, |b| b.is_ascii_alphanumeric() || b == b'-') >= 10
        {
            return true;
        }
        if word_boundary_before(value, index) {
            if rest.starts_with(b"sk-")
                && run_len(bytes, index + 3, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 20
            {
                return true;
            }
            if rest.len() >= 20
                && (rest.starts_with(b"AKIA") || rest.starts_with(b"ASIA"))
                && rest[4..20]
                    .iter()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
                && word_boundary_after(value, index + 20)
            {
                return true;
            }
            if rest.starts_with(b"AIza")
                && run_len(bytes, index + 4, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 30
            {
                return true;
            }
            if rest.starts_with(b"glpat-")
                && run_len(bytes, index + 6, |b| {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                }) >= 16
            {
                return true;
            }
            if rest.starts_with(b"eyJ") && jwt_like(bytes, index + 3) {
                return true;
            }
        }
        if rest.starts_with(b"-----BEGIN ") {
            let mut cursor = index + 11;
            while cursor < len {
                if bytes[cursor..].starts_with(b"PRIVATE KEY-----") {
                    return true;
                }
                if !(bytes[cursor] == b' ' || bytes[cursor].is_ascii_uppercase()) {
                    break;
                }
                cursor += 1;
            }
        }
        for kw in [
            &b"api_key"[..],
            b"api-key",
            b"apikey",
            b"secret",
            b"password",
            b"passwd",
            b"access_token",
            b"access-token",
            b"accesstoken",
            b"auth_token",
            b"auth-token",
            b"authtoken",
            b"token",
        ] {
            if eq_ignore_ascii(rest, kw) {
                let mut cursor = index + kw.len();
                if cursor < len && matches!(bytes[cursor], b'\'' | b'"') {
                    cursor += 1;
                }
                while cursor < len && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < len && matches!(bytes[cursor], b'=' | b':') {
                    cursor += 1;
                    while cursor < len && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor < len && matches!(bytes[cursor], b'\'' | b'"') {
                        cursor += 1;
                    }
                    let val_len = run_len(bytes, cursor, |b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+' | b'=')
                    });
                    if val_len >= 16 {
                        return true;
                    }
                }
            }
        }
        if rest.starts_with(b"//") {
            let mut cursor = index + 2;
            let user_start = cursor;
            while cursor < len
                && !bytes[cursor].is_ascii_whitespace()
                && !matches!(bytes[cursor], b'/' | b'@' | b':')
            {
                cursor += 1;
            }
            if cursor > user_start && cursor < len && bytes[cursor] == b':' {
                cursor += 1;
                let pass_start = cursor;
                while cursor < len
                    && !bytes[cursor].is_ascii_whitespace()
                    && !matches!(bytes[cursor], b'/' | b'@')
                {
                    cursor += 1;
                }
                if cursor > pass_start && cursor < len && bytes[cursor] == b'@' {
                    return true;
                }
            }
        }
    }
    false
}
