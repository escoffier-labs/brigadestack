//! Per-run worker memory grants (#2615): short-lived, read-only `brw.*`
//! bearers a node hands to one dispatched worker attempt.
//!
//! Grants live in the hub file. Every change is a replayable command on the
//! shared hub writer, submitted by the route's grant service, and the memory
//! store only reads them. A worker read holds no write lock: it checks the
//! grant and the policy fence, reads one memory snapshot, then checks both
//! again before it answers.
use super::{
    Conn, Credential, Reply, Store, auth, error, ids, invalid, num, reads, search, text, verifier,
};
use crate::policy_doc::normalize_repository_key;
use crate::writer::{ApplyError, Command, ReadTx, WriteTx};
use rusqlite::types::Value;
use serde_json::{Map, Value as Json, json};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use subtle::ConstantTimeEq;

pub const FAMILY: &str = "worker_memory_grants";
pub const TOKEN_PREFIX: &str = "brw.";
pub const REFUSED: &str = "worker_memory_refused";
pub const MAX_TTL_MS: i64 = 3_600_000;
pub const MAX_PER_NODE: i64 = 64;
pub const MAX_PER_RUN: i64 = 16;
/// How long an ended grant stays readable before the sweep deletes it.
pub const RETENTION_MS: i64 = 7 * 86_400_000;
pub const SWEEP_ROWS: i64 = 256;
/// Revisions one check may scan. A grant lives at most an hour, so a longer
/// range fails closed instead of parsing without bound.
const SCAN_MAX: i64 = 1024;
const SCAN_PAGE: i64 = 16;
const FENCE_MAX: usize = 1024;
/// Reasons only the hub records.
const RESERVED_REASONS: [&str; 3] = ["ttl_expired", "unissued_expired", "node_generation_rotated"];

/// The one refusal a worker sees. It never says which check failed.
pub fn refused() -> Reply {
    error(403, REFUSED, "worker memory access refused")
}
fn refused_for(reason: &str) -> Reply {
    let mut reply = refused();
    reply.body["reason"] = json!(reason);
    reply
}
fn not_found() -> Reply {
    error(
        404,
        "worker_memory_grant_not_found",
        "no such worker memory grant",
    )
}

/// A new bearer and the digest the hub stores. Only the issue reply carries
/// the bearer.
pub fn mint_bearer() -> std::io::Result<(String, String)> {
    use base64::Engine;
    let mut raw = [0u8; 32];
    crate::platform::random_bytes(&mut raw)?;
    let bearer = format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
    );
    let digest = ids::sha256_hex(bearer.as_bytes());
    Ok((bearer, digest))
}
pub fn valid_bearer(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|t| {
        t.len() == 43
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    })
}

/// What a request's `Authorization` headers say about worker tokens.
#[derive(Debug, PartialEq, Eq)]
pub enum Presented<'a> {
    /// No worker token and at most one header.
    Other,
    /// Exactly one header holding exactly one worker token.
    Worker(&'a str),
    /// A worker token beside another credential or in a malformed header.
    Mixed,
    /// More than one header, none with a worker token.
    Duplicate,
}
/// Reads every header with the scheme matched case-insensitively (RFC 6750),
/// so no spelling a later handler would treat differently slips past.
pub fn presented<'a>(headers: impl Iterator<Item = &'a [u8]>) -> Presented<'a> {
    let is_space = |b: &u8| b.is_ascii_whitespace();
    let mut count = 0;
    let mut worker = None;
    let mut mixed = false;
    for header in headers {
        count += 1;
        let parts = header.split(|b| *b == b',').count();
        for part in header.split(|b| *b == b',') {
            let part = part.trim_ascii();
            let Some(end) = part.iter().position(is_space) else {
                continue;
            };
            let token = part[end..].trim_ascii();
            if !part[..end].eq_ignore_ascii_case(b"bearer")
                || !token.starts_with(TOKEN_PREFIX.as_bytes())
            {
                continue;
            }
            mixed |= parts > 1 || worker.is_some();
            match std::str::from_utf8(token) {
                Ok(token) => worker = Some(token),
                Err(_) => mixed = true,
            }
        }
    }
    match worker {
        _ if mixed => Presented::Mixed,
        Some(_) if count > 1 => Presented::Mixed,
        Some(token) => Presented::Worker(token),
        None if count > 1 => Presented::Duplicate,
        None => Presented::Other,
    }
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction]` with `Z` or a numeric offset, in Unix
/// milliseconds. A naive, malformed or impossible time is `None`.
pub fn strict_utc_ms(raw: &str) -> Option<i64> {
    let b = raw.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if b.len() < 20
        || !raw.is_ascii()
        || ![0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .into_iter()
            .all(digits)
        || (b[4], b[7], b[10], b[13], b[16]) != (b'-', b'-', b'T', b':', b':')
        || &raw[17..19] > "59"
    {
        return None;
    }
    let mut zone = &raw[19..];
    if let Some(fraction) = zone.strip_prefix('.') {
        zone = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        if zone.len() == fraction.len() {
            return None;
        }
    }
    let z = zone.as_bytes();
    let offset = z.len() == 6
        && matches!(z[0], b'+' | b'-')
        && z[3] == b':'
        && [1, 2, 4, 5].iter().all(|i| z[*i].is_ascii_digit());
    if zone != "Z" && !offset {
        return None;
    }
    let ms = crate::policy::parse_iso_us(raw)?.div_euclid(1000);
    // Day 31 of a shorter month rolls into the next one. Refuse it instead.
    let local = crate::policy::parse_iso_us(&format!("{}Z", &raw[..19]))?.div_euclid(1000);
    ids::isoformat(local).starts_with(&raw[..10]).then_some(ms)
}

fn t(s: &str) -> Value {
    Value::Text(s.into())
}
fn opt(s: &Option<String>) -> Value {
    s.as_deref().map_or(Value::Null, t)
}
fn some_text(v: &Value) -> Option<String> {
    matches!(v, Value::Text(_)).then(|| text(v))
}
fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}
/// No table means no grants: reads never create it.
fn present<T: ReadTx + ?Sized>(tx: &T) -> rusqlite::Result<bool> {
    Ok(!tx
        .query(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1",
            &[t(FAMILY)],
        )?
        .is_empty())
}

/// One grant row beside the hub rows its authority rests on.
#[derive(Clone, Debug)]
pub struct Grant {
    pub grant_id: String,
    pub state: String,
    pub node_id: String,
    pub repo: String,
    pub run_id: String,
    pub seat: String,
    pub attempt_id: String,
    pub harness: String,
    pub session_id: Option<String>,
    pub decision_id: Option<String>,
    pub reservation_id: Option<String>,
    pub enrolled_at: String,
    node_generation: String,
    pub policy_version: i64,
    pub created_ms: i64,
    pub deadline_ms: i64,
    grant_digest: Option<String>,
    pub issued_ms: Option<i64>,
    pub expires_ms: Option<i64>,
    pub ended_ms: Option<i64>,
    pub ended_reason: Option<String>,
    pub ended_by_class: Option<String>,
    /// (created_at, token digest) of the live node row.
    node: Option<(String, String)>,
    /// (state, expires_at, decision_id, node_id) of the bound reservation.
    reservation: Option<[String; 4]>,
}
const GRANT_SQL: &str = "SELECT g.grant_id,g.state,g.node_id,g.repo,g.run_id,g.seat,g.attempt_id,g.harness,g.session_id,g.decision_id,g.reservation_id,g.enrolled_at,g.node_generation,g.policy_version,g.created_ms,g.deadline_ms,g.grant_digest,g.issued_ms,g.expires_ms,g.ended_ms,g.ended_reason,g.ended_by_class,n.created_at,n.token_sha256,n.revoked_at,r.state,r.expires_at,r.decision_id,r.node_id FROM worker_memory_grants g LEFT JOIN nodes n ON n.node_id=g.node_id LEFT JOIN fleet_reservations r ON r.reservation_id=g.reservation_id WHERE ";

impl Grant {
    fn load<T: ReadTx + ?Sized>(
        tx: &T,
        filter: &str,
        params: &[Value],
    ) -> rusqlite::Result<Option<Self>> {
        if !present(tx)? {
            return Ok(None);
        }
        let rows = tx.query(&format!("{GRANT_SQL}{filter}"), params)?;
        let Some(r) = rows.first() else {
            return Ok(None);
        };
        let node = match (&r[22], &r[23], &r[24]) {
            (Value::Text(created), Value::Text(digest), Value::Null) => {
                Some((created.clone(), digest.clone()))
            }
            _ => None,
        };
        let int = |v: &Value| num(v).ok_or(rusqlite::Error::InvalidQuery);
        Ok(Some(Self {
            grant_id: text(&r[0]),
            state: text(&r[1]),
            node_id: text(&r[2]),
            repo: text(&r[3]),
            run_id: text(&r[4]),
            seat: text(&r[5]),
            attempt_id: text(&r[6]),
            harness: text(&r[7]),
            session_id: some_text(&r[8]),
            decision_id: some_text(&r[9]),
            reservation_id: some_text(&r[10]),
            enrolled_at: text(&r[11]),
            node_generation: text(&r[12]),
            policy_version: int(&r[13])?,
            created_ms: int(&r[14])?,
            deadline_ms: int(&r[15])?,
            grant_digest: some_text(&r[16]),
            issued_ms: num(&r[17]),
            expires_ms: num(&r[18]),
            ended_ms: num(&r[19]),
            ended_reason: some_text(&r[20]),
            ended_by_class: some_text(&r[21]),
            node,
            reservation: matches!(r[25], Value::Text(_))
                .then(|| [text(&r[25]), text(&r[26]), text(&r[27]), text(&r[28])]),
        }))
    }
    fn expired(&self, now_ms: i64) -> bool {
        self.deadline_ms <= now_ms || self.expires_ms.is_some_and(|at| at <= now_ms)
    }
    fn terminal(&self) -> bool {
        !matches!(self.state.as_str(), "admitted" | "active")
    }
    /// Whether the node is still the enrollment and token that admitted this.
    fn owned(&self) -> Result<(), &'static str> {
        let Some((created_at, digest)) = &self.node else {
            return Err("node_revoked");
        };
        if *created_at != self.enrolled_at {
            return Err("node_reenrolled");
        }
        if !same(digest, &self.node_generation) {
            return Err("node_rotated");
        }
        Ok(())
    }
    /// Every row check but the state and the policy fence.
    fn authority(&self, now_ms: i64) -> Result<(), &'static str> {
        if self.expired(now_ms) {
            return Err("expired");
        }
        self.owned()?;
        if self.reservation_id.is_some() || self.decision_id.is_some() {
            let live = self
                .reservation
                .as_ref()
                .is_some_and(|[state, expires, decision, node]| {
                    state == "active"
                        && Some(decision) == self.decision_id.as_ref()
                        && *node == self.node_id
                        && strict_utc_ms(expires).is_some_and(|at| at > now_ms)
                });
            if !live {
                return Err("reservation_inactive");
            }
        }
        Ok(())
    }
    /// Whether this row serves a read presented with `digest`.
    fn serves(&self, digest: &str, now_ms: i64) -> Result<(), &'static str> {
        if !self
            .grant_digest
            .as_deref()
            .is_some_and(|d| same(d, digest))
        {
            return Err("unknown_grant");
        }
        if self.state != "active" || self.expires_ms.is_none() {
            return Err("grant_ended");
        }
        self.authority(now_ms)
    }
    /// `fenced`: the policy still delegates the repository.
    pub fn public(&self, now_ms: i64, fenced: bool) -> Json {
        json!({
            "grant_id": self.grant_id, "state": self.state,
            "live": fenced && self.state == "active" && self.authority(now_ms).is_ok(),
            "node_id": self.node_id, "repo": self.repo, "run_id": self.run_id,
            "seat": self.seat, "attempt_id": self.attempt_id, "harness": self.harness,
            "session_id": self.session_id, "decision_id": self.decision_id,
            "reservation_id": self.reservation_id, "enrolled_at": self.enrolled_at,
            "policy_version": self.policy_version, "created_ms": self.created_ms,
            "deadline_ms": self.deadline_ms, "issued_ms": self.issued_ms,
            "expires_ms": self.expires_ms, "ended_ms": self.ended_ms,
            "ended_reason": self.ended_reason, "ended_by_class": self.ended_by_class,
        })
    }
}

// --- Policy fence -------------------------------------------------------------

/// Whether one policy document lets `node` read `key`. Unreadable is no.
fn delegates(document: &Value, node: &str, key: &str) -> bool {
    let Value::Text(raw) = document else {
        return false;
    };
    serde_json::from_str::<Json>(raw).is_ok_and(|doc| {
        doc["memory"]["local_worker_reads"][node]["repositories"]
            .as_array()
            .is_some_and(|items| {
                items
                    .iter()
                    .filter_map(Json::as_str)
                    .any(|name| normalize_repository_key(name) == key)
            })
    })
}
fn current_revision<T: ReadTx + ?Sized>(tx: &T) -> rusqlite::Result<Option<i64>> {
    Ok(tx
        .query(
            "SELECT current_revision FROM fleet_policy_meta WHERE singleton=1",
            &[],
        )?
        .first()
        .and_then(|r| num(&r[0])))
}
/// The highest revision in `(after, through]` that is missing, unreadable or
/// does not delegate the repository.
fn last_revoked<T: ReadTx + ?Sized>(
    tx: &T,
    node: &str,
    key: &str,
    mut after: i64,
    through: i64,
) -> rusqlite::Result<Option<i64>> {
    let mut revoked = None;
    while after < through {
        let rows = tx.query(
            "SELECT revision,document FROM fleet_policy_revisions WHERE revision>?1 AND revision<=?2 ORDER BY revision LIMIT ?3",
            &[
                Value::Integer(after),
                Value::Integer(through),
                Value::Integer(SCAN_PAGE),
            ],
        )?;
        if rows.is_empty() {
            return Ok(Some(through));
        }
        for row in rows {
            let revision = num(&row[0]).ok_or(rusqlite::Error::InvalidQuery)?;
            if revision != after + 1 {
                revoked = Some(revision - 1);
            }
            if !delegates(&row[1], node, key) {
                revoked = Some(revision);
            }
            after = revision;
        }
    }
    Ok(revoked)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Scanned {
    from: i64,
    through: i64,
    /// The highest revoking revision in `from..=through`, or 0.
    revoked: i64,
}
/// The monotonic fence: a grant lives only while every revision since its
/// admission delegates the repository, so removing and re-adding one still
/// ends it. The cache only saves rescans; `current_revision` is read each time
/// because Python commits policy revisions too.
#[derive(Default)]
pub struct PolicyFence(Mutex<HashMap<(String, String), Scanned>>);
impl PolicyFence {
    /// The current revision the grant is still good at, or why it is not.
    pub fn check<T: ReadTx + ?Sized>(
        &self,
        tx: &T,
        node: &str,
        repo: &str,
        policy_version: i64,
    ) -> rusqlite::Result<Result<i64, &'static str>> {
        let Some(current) = current_revision(tx)? else {
            return Ok(Err("policy_missing"));
        };
        if current < policy_version || policy_version < 1 {
            return Ok(Err("policy_regressed"));
        }
        let key = (node.to_string(), normalize_repository_key(repo));
        let known = self
            .0
            .lock()
            .unwrap()
            .get(&key)
            .copied()
            // An entry that ends before this grant began says nothing about
            // it, and would widen the scan to every revision in between.
            .filter(|s| {
                s.from <= policy_version && s.through >= policy_version - 1 && s.through <= current
            });
        let base = known.unwrap_or(Scanned {
            from: policy_version,
            through: policy_version - 1,
            revoked: 0,
        });
        if current - base.through > SCAN_MAX {
            return Ok(Err("policy_scan_limit"));
        }
        let found = last_revoked(tx, node, &key.1, base.through, current)?;
        let next = Scanned {
            from: base.from,
            through: current,
            revoked: found.unwrap_or(0).max(base.revoked),
        };
        if known != Some(next) {
            let mut cache = self.0.lock().unwrap();
            if cache.len() >= FENCE_MAX && !cache.contains_key(&key) {
                cache.clear();
            }
            cache.insert(key, next);
        }
        Ok(if next.revoked >= policy_version {
            Err("policy_revoked")
        } else {
            Ok(current)
        })
    }
    #[cfg(test)]
    pub(super) fn scanned(&self, node: &str, repo: &str) -> Option<(i64, i64, i64)> {
        self.0
            .lock()
            .unwrap()
            .get(&(node.into(), normalize_repository_key(repo)))
            .map(|s| (s.from, s.through, s.revoked))
    }
}

// --- Requests -----------------------------------------------------------------

fn field<'a>(map: &'a Map<String, Json>, name: &str) -> Result<Option<&'a str>, Reply> {
    match map.get(name) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) if valid_label(s) => Ok(Some(s)),
        _ => Err(invalid(&format!(
            "{name} must be 1 to 200 characters of letters, digits and ._:/@- starting with a letter or digit"
        ))),
    }
}
fn required<'a>(map: &'a Map<String, Json>, name: &str) -> Result<&'a str, Reply> {
    field(map, name)?.ok_or_else(|| invalid(&format!("{name} is required")))
}
fn valid_label(s: &str) -> bool {
    (1..=200).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/@-".contains(&b))
}
fn closed(map: &Map<String, Json>, allowed: &[&str]) -> Result<(), Reply> {
    match map
        .keys()
        .find(|k| *k != "action" && !allowed.contains(&k.as_str()))
    {
        Some(k) => Err(invalid(&format!("unknown worker grant field {k:?}"))),
        None => Ok(()),
    }
}
fn valid_attempt(seat: &str, attempt: &str) -> bool {
    attempt
        .strip_prefix(seat)
        .and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|n| {
            !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok()
        })
}

/// The immutable binding a node asks for.
#[derive(Clone, Debug)]
pub struct Admission {
    pub repo: String,
    pub run_id: String,
    pub seat: String,
    pub attempt_id: String,
    session_id: Option<String>,
    harness: String,
    decision_id: Option<String>,
    reservation_id: Option<String>,
    ttl_ms: i64,
}
impl Admission {
    pub fn parse(map: &Map<String, Json>) -> Result<Self, Reply> {
        closed(
            map,
            &[
                "repo",
                "run_id",
                "seat",
                "attempt_id",
                "session_id",
                "harness",
                "decision_id",
                "reservation_id",
                "ttl_ms",
            ],
        )?;
        let repo = map
            .get("repo")
            .and_then(Json::as_str)
            .filter(|r| ids::valid_scope(&format!("repo:{r}")))
            .ok_or_else(|| invalid("repo must be an exact repository identity"))?;
        let seat = required(map, "seat")?;
        let attempt_id = required(map, "attempt_id")?;
        if !valid_attempt(seat, attempt_id) {
            return Err(invalid("attempt_id must be <seat>:<positive integer>"));
        }
        let ttl_ms = match map.get("ttl_ms") {
            None | Some(Json::Null) => MAX_TTL_MS,
            Some(v) => v
                .as_i64()
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid("ttl_ms must be a positive integer"))?
                .min(MAX_TTL_MS),
        };
        let own = |v: Option<&str>| v.map(String::from);
        let decision_id = own(field(map, "decision_id")?);
        let reservation_id = own(field(map, "reservation_id")?);
        if decision_id.is_some() != reservation_id.is_some() {
            return Err(invalid(
                "decision_id and reservation_id must be given together",
            ));
        }
        let harness = match map.get("harness") {
            Some(Json::String(s)) if s.is_empty() => String::new(),
            _ => field(map, "harness")?.unwrap_or("").into(),
        };
        Ok(Self {
            repo: repo.into(),
            run_id: required(map, "run_id")?.into(),
            seat: seat.into(),
            attempt_id: attempt_id.into(),
            session_id: own(field(map, "session_id")?),
            harness,
            decision_id,
            reservation_id,
            ttl_ms,
        })
    }
}

/// Which grant a revoke or status names. The slot form lets a supervisor that
/// lost the admit reply find the grant it may hold.
#[derive(Clone, Debug)]
pub enum Selector {
    Id(String),
    Slot {
        node_id: String,
        run_id: String,
        seat: String,
        attempt_id: String,
    },
    /// Admin only: every live grant of a node, a run or both.
    Bulk {
        node_id: Option<String>,
        run_id: Option<String>,
    },
}
impl Selector {
    pub fn parse(
        map: &Map<String, Json>,
        credential: &Credential,
        bulk: bool,
    ) -> Result<Self, Reply> {
        let admin = *credential == Credential::Admin;
        let get = |name| field(map, name).map(|v| v.map(String::from));
        let (id, node, run) = (get("grant_id")?, get("node_id")?, get("run_id")?);
        let (seat, attempt) = (get("seat")?, get("attempt_id")?);
        if node.is_some() && !admin {
            return Err(invalid("node_id is for the admin credential"));
        }
        match (id, node, run, seat, attempt) {
            (Some(id), None, None, None, None) => Ok(Self::Id(id)),
            (None, node, Some(run_id), Some(seat), Some(attempt_id))
                if node.is_some() || !admin =>
            {
                Ok(Self::Slot {
                    node_id: node.unwrap_or_else(|| credential.principal().into()),
                    run_id,
                    seat,
                    attempt_id,
                })
            }
            (None, node_id, run_id, None, None)
                if admin && bulk && (node_id.is_some() || run_id.is_some()) =>
            {
                Ok(Self::Bulk { node_id, run_id })
            }
            _ => Err(invalid(
                "name one grant by grant_id or by run_id, seat and attempt_id",
            )),
        }
    }
    fn load<T: ReadTx + ?Sized>(&self, tx: &T) -> rusqlite::Result<Option<Grant>> {
        match self {
            Self::Id(id) => Grant::load(tx, "g.grant_id=?1", &[t(id)]),
            Self::Slot {
                node_id,
                run_id,
                seat,
                attempt_id,
            } => Grant::load(
                tx,
                "g.node_id=?1 AND g.run_id=?2 AND g.seat=?3 AND g.attempt_id=?4",
                &[t(node_id), t(run_id), t(seat), t(attempt_id)],
            ),
            Self::Bulk { .. } => Ok(None),
        }
    }
}
pub fn parse_status(map: &Map<String, Json>, credential: &Credential) -> Result<Selector, Reply> {
    closed(
        map,
        &["grant_id", "node_id", "run_id", "seat", "attempt_id"],
    )?;
    Selector::parse(map, credential, false)
}
pub fn parse_issue(map: &Map<String, Json>) -> Result<String, Reply> {
    closed(map, &["grant_id"])?;
    Ok(required(map, "grant_id")?.into())
}
pub fn parse_revoke(
    map: &Map<String, Json>,
    credential: &Credential,
) -> Result<(Selector, String), Reply> {
    closed(
        map,
        &[
            "grant_id",
            "node_id",
            "run_id",
            "seat",
            "attempt_id",
            "reason",
        ],
    )?;
    let reason = match map.get("reason") {
        None | Some(Json::Null) => format!("{}_revoked", credential.class()),
        Some(v) => v
            .as_str()
            .filter(|s| {
                (1..=64).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && !RESERVED_REASONS.contains(s)
            })
            .ok_or_else(|| invalid("reason must be 1 to 64 lowercase letters and underscores"))?
            .into(),
    };
    Ok((Selector::parse(map, credential, true)?, reason))
}

// --- Hub writer commands ------------------------------------------------------

/// A command's answer: the reply, and what the metrics and audit log record.
fn answer(reply: Reply, event: &str, grant: Option<&Grant>) -> Json {
    json!({"status": reply.status, "body": reply.body, "event": event,
        "grant": grant.map(|g| json!({"grant_id": g.grant_id, "node_id": g.node_id,
            "run_id": g.run_id, "attempt_id": g.attempt_id}))})
}
fn refuse(reply: Reply, grant: Option<&Grant>) -> Result<Json, ApplyError> {
    Err(ApplyError::Refused(answer(reply, "refused", grant)))
}

/// The caller as a live node, re-read under the write lock: (id, digest,
/// created_at).
fn live_node(
    tx: &dyn WriteTx,
    credential: &Credential,
    admin: &str,
) -> Result<(String, String, String), ApplyError> {
    let Credential::Node { id, digest } = credential else {
        return Err(ApplyError::Refused(answer(refused(), "refused", None)));
    };
    if let Err(reply) = auth::still_valid(tx, credential, admin)? {
        return Err(ApplyError::Refused(answer(reply, "refused", None)));
    }
    let rows = tx.query("SELECT created_at FROM nodes WHERE node_id=?1", &[t(id)])?;
    let created = rows.first().map(|r| text(&r[0])).unwrap_or_default();
    Ok((id.clone(), digest.clone(), created))
}

/// `grant_id` is minted before submission so a replayed batch writes the same row.
pub struct Admit {
    pub credential: Credential,
    pub admin: String,
    pub grant_id: String,
    pub request: Admission,
    pub fence: Arc<PolicyFence>,
    pub now_ms: i64,
}
impl Command for Admit {
    fn apply(&self, tx: &dyn WriteTx) -> Result<Json, ApplyError> {
        let (node, digest, created_at) = live_node(tx, &self.credential, &self.admin)?;
        let (r, now) = (&self.request, self.now_ms);
        let key = normalize_repository_key(&r.repo);
        let Some(revision) = current_revision(tx)?.filter(|n| *n > 0) else {
            return refuse(refused_for("policy_missing"), None);
        };
        if last_revoked(tx, &node, &key, revision - 1, revision)?.is_some() {
            return refuse(refused_for("policy_not_delegated"), None);
        }
        let mut deadline_ms = now + r.ttl_ms;
        if let (Some(decision), Some(reservation)) = (&r.decision_id, &r.reservation_id) {
            let rows = tx.query(
                "SELECT d.repo_identity,r.expires_at FROM fleet_reservations r JOIN fleet_route_decisions d ON d.decision_id=r.decision_id AND d.reservation_id=r.reservation_id WHERE r.reservation_id=?1 AND r.decision_id=?2 AND r.node_id=?3 AND r.seat=?4 AND r.state='active'",
                &[t(reservation), t(decision), t(&node), t(&r.seat)],
            )?;
            let bound = rows
                .first()
                .filter(|row| normalize_repository_key(&text(&row[0])) == key)
                .and_then(|row| strict_utc_ms(&text(&row[1])))
                .filter(|at| *at > now);
            let Some(until) = bound else {
                return refuse(refused_for("reservation_inactive"), None);
            };
            deadline_ms = deadline_ms.min(until);
        }
        let slot = Selector::Slot {
            node_id: node.clone(),
            run_id: r.run_id.clone(),
            seat: r.seat.clone(),
            attempt_id: r.attempt_id.clone(),
        };
        if let Some(g) = slot.load(tx)? {
            let same_binding = !g.terminal()
                && g.authority(now).is_ok()
                && g.repo == r.repo
                && g.session_id == r.session_id
                && g.harness == r.harness
                && g.decision_id == r.decision_id
                && g.reservation_id == r.reservation_id
                && self
                    .fence
                    .check(tx, &node, &g.repo, g.policy_version)?
                    .is_ok();
            if !same_binding {
                return refuse(
                    error(
                        409,
                        "worker_memory_conflict",
                        "this attempt already has a different or ended grant",
                    ),
                    Some(&g),
                );
            }
            let body = json!({"status": "already_admitted", "state": g.state,
                "grant_id": g.grant_id, "deadline_ms": g.deadline_ms,
                "policy_version": g.policy_version, "enrolled_at": g.enrolled_at});
            return Ok(answer(Reply::new(200, body), "replayed", Some(&g)));
        }
        if let Some(decision) = &r.decision_id {
            let taken = tx.query(
                "SELECT 1 FROM worker_memory_grants WHERE decision_id=?1 AND attempt_id=?2",
                &[t(decision), t(&r.attempt_id)],
            )?;
            if !taken.is_empty() {
                return refuse(
                    error(
                        409,
                        "worker_memory_conflict",
                        "this decision and attempt already have a grant",
                    ),
                    None,
                );
            }
        }
        // A grant whose node or reservation is gone holds no slot: the node
        // could not even revoke one from an earlier enrollment. One fenced by
        // the policy keeps its slot until it is revoked or its deadline passes,
        // because judging it means reading policy history under the write lock.
        let live = "SELECT count(*) FROM worker_memory_grants g WHERE node_id=?1 AND state IN ('admitted','active') AND deadline_ms>?2 AND (expires_ms IS NULL OR expires_ms>?2) AND enrolled_at=?3 AND node_generation=?4 AND (reservation_id IS NULL OR EXISTS(SELECT 1 FROM fleet_reservations r WHERE r.reservation_id=g.reservation_id AND r.decision_id=g.decision_id AND r.node_id=g.node_id AND r.state='active' AND unixepoch(r.expires_at,'subsec')*1000>?2))";
        let mut held_by = vec![t(&node), Value::Integer(now), t(&created_at), t(&digest)];
        let per_node = tx.query(live, &held_by)?;
        held_by.push(t(&r.run_id));
        let per_run = tx.query(&format!("{live} AND run_id=?5"), &held_by)?;
        let held = |rows: &[Vec<Value>]| rows.first().and_then(|r| num(&r[0])).unwrap_or(i64::MAX);
        if held(&per_node) >= MAX_PER_NODE || held(&per_run) >= MAX_PER_RUN {
            let mut reply = refused_for("grant_cap");
            reply.status = 429;
            return refuse(reply, None);
        }
        tx.execute(
            "INSERT INTO worker_memory_grants(grant_id,state,decision_id,reservation_id,run_id,session_id,seat,attempt_id,harness,node_id,enrolled_at,node_generation,repo,policy_version,created_ms,deadline_ms) VALUES(?1,'admitted',?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)",
            &[
                t(&self.grant_id),
                opt(&r.decision_id),
                opt(&r.reservation_id),
                t(&r.run_id),
                opt(&r.session_id),
                t(&r.seat),
                t(&r.attempt_id),
                t(&r.harness),
                t(&node),
                t(&created_at),
                t(&digest),
                t(&r.repo),
                Value::Integer(revision),
                Value::Integer(now),
                Value::Integer(deadline_ms),
            ],
        )?;
        let grant = slot.load(tx)?;
        let body = json!({"status": "admitted", "grant_id": self.grant_id,
            "deadline_ms": deadline_ms, "policy_version": revision, "enrolled_at": created_at});
        Ok(answer(Reply::new(201, body), "admitted", grant.as_ref()))
    }
}

/// Holds only the digest. The service adds the bearer to an `issued` answer.
pub struct Issue {
    pub credential: Credential,
    pub admin: String,
    pub grant_id: String,
    pub digest: String,
    /// The revision the caller's policy check reached.
    pub fenced: i64,
    pub now_ms: i64,
}
impl Command for Issue {
    fn apply(&self, tx: &dyn WriteTx) -> Result<Json, ApplyError> {
        let (node, _, _) = live_node(tx, &self.credential, &self.admin)?;
        let now = self.now_ms;
        let Some(g) = Selector::Id(self.grant_id.clone())
            .load(tx)?
            .filter(|g| g.node_id == node)
        else {
            return refuse(refused_for("unknown_grant"), None);
        };
        if g.terminal() {
            return refuse(refused_for("grant_ended"), Some(&g));
        }
        // Only admin and the sweep may end an earlier enrollment's grant.
        if let Err(reason) = g.owned() {
            return refuse(refused_for(reason), Some(&g));
        }
        if g.expired(now) {
            expire(tx, "grant_id=?2", t(&g.grant_id), now)?;
            // Committed, unlike a refusal: the row is now terminal.
            return Ok(answer(refused_for("expired"), "expired", Some(&g)));
        }
        if let Err(reason) = g.authority(now) {
            return refuse(refused_for(reason), Some(&g));
        }
        let Some(current) = current_revision(tx)?.filter(|n| *n >= self.fenced) else {
            return refuse(refused_for("policy_regressed"), Some(&g));
        };
        let from = self.fenced.max(g.policy_version - 1);
        if current - from > SCAN_MAX
            || last_revoked(tx, &node, &normalize_repository_key(&g.repo), from, current)?.is_some()
        {
            return refuse(refused_for("policy_revoked"), Some(&g));
        }
        if g.state == "active"
            && !g
                .grant_digest
                .as_deref()
                .is_some_and(|d| same(d, &self.digest))
        {
            let body = json!({"status": "already_issued", "grant_id": g.grant_id,
                "expires_ms": g.expires_ms});
            return Ok(answer(Reply::new(200, body), "replayed", Some(&g)));
        }
        let expires_ms = g.deadline_ms.min(now + MAX_TTL_MS);
        if g.state == "admitted" {
            let changed = tx.execute(
                "UPDATE worker_memory_grants SET state='active',grant_digest=?2,issued_ms=?3,expires_ms=?4 WHERE grant_id=?1 AND state='admitted' AND grant_digest IS NULL",
                &[
                    t(&g.grant_id),
                    t(&self.digest),
                    Value::Integer(now),
                    Value::Integer(expires_ms),
                ],
            )?;
            if changed != 1 {
                return refuse(refused_for("grant_ended"), Some(&g));
            }
        }
        let body = json!({"status": "issued", "grant_id": g.grant_id,
            "expires_ms": g.expires_ms.unwrap_or(expires_ms)});
        Ok(answer(Reply::new(201, body), "issued", Some(&g)))
    }
}

fn expire(tx: &dyn WriteTx, filter: &str, param: Value, now_ms: i64) -> rusqlite::Result<usize> {
    tx.execute(
        &format!(
            "UPDATE worker_memory_grants SET state='expired',ended_ms=max(?1,1),ended_reason=CASE WHEN state='active' THEN 'ttl_expired' ELSE 'unissued_expired' END,ended_by_class='sweep' WHERE {filter}"
        ),
        &[Value::Integer(now_ms), param],
    )
}

pub struct Revoke {
    pub credential: Credential,
    pub admin: String,
    pub selector: Selector,
    pub reason: String,
    pub now_ms: i64,
}
impl Command for Revoke {
    fn apply(&self, tx: &dyn WriteTx) -> Result<Json, ApplyError> {
        const END: &str = "UPDATE worker_memory_grants SET state='revoked',ended_ms=?1,ended_reason=?2,ended_by_class=?3 WHERE state IN ('admitted','active')";
        let node = match &self.credential {
            Credential::Admin => None,
            _ => Some(live_node(tx, &self.credential, &self.admin)?),
        };
        let ended_ms = self.now_ms.max(1);
        let ended = |reason: &str| {
            vec![
                Value::Integer(ended_ms),
                t(reason),
                t(self.credential.class()),
            ]
        };
        if let Selector::Bulk { node_id, run_id } = &self.selector {
            let mut params = ended(&self.reason);
            params.extend([opt(node_id), opt(run_id)]);
            let revoked = if present(tx)? {
                tx.execute(
                    &format!("{END} AND (?4 IS NULL OR node_id=?4) AND (?5 IS NULL OR run_id=?5)"),
                    &params,
                )?
            } else {
                0
            };
            let body =
                json!({"status": "revoked", "revoked": revoked, "ended_reason": self.reason});
            let mut out = answer(Reply::new(200, body), "revoked", None);
            out["count"] = json!(revoked);
            return Ok(out);
        }
        // Another node's grant answers exactly like one that does not exist.
        let Some(g) = self
            .selector
            .load(tx)?
            .filter(|g| node.as_ref().is_none_or(|(id, _, _)| *id == g.node_id))
        else {
            return refuse(not_found(), None);
        };
        let reply = |ended_ms: Option<i64>, reason: Option<&str>, state: &str| {
            Reply::new(
                200,
                json!({"status": state, "grant_id": g.grant_id, "ended_ms": ended_ms,
                    "ended_reason": reason}),
            )
        };
        if g.terminal() {
            let done = reply(g.ended_ms, g.ended_reason.as_deref(), &g.state);
            return Ok(answer(done, "replayed", Some(&g)));
        }
        let mut reason = self.reason.as_str();
        if let Some((_, digest, created_at)) = &node {
            if *created_at != g.enrolled_at {
                return refuse(refused_for("node_reenrolled"), Some(&g));
            }
            if !same(digest, &g.node_generation) {
                reason = "node_generation_rotated";
            }
        }
        let mut params = ended(reason);
        params.push(t(&g.grant_id));
        tx.execute(&format!("{END} AND grant_id=?4"), &params)?;
        let done = reply(Some(ended_ms), Some(reason), "revoked");
        Ok(answer(done, "revoked", Some(&g)))
    }
}

/// Expires overdue grants, then deletes old ended ones, at most
/// [`SWEEP_ROWS`] rows in all.
pub struct Sweep {
    pub clock: ids::Clock,
    pub metrics: Arc<Metrics>,
    expired: AtomicU64,
}
impl Sweep {
    pub fn new(clock: ids::Clock, metrics: Arc<Metrics>) -> Self {
        Self {
            clock,
            metrics,
            expired: AtomicU64::new(0),
        }
    }
}
impl Command for Sweep {
    fn apply(&self, tx: &dyn WriteTx) -> Result<Json, ApplyError> {
        self.expired.store(0, Relaxed);
        if !present(tx)? {
            return Ok(json!({"expired": 0, "purged": 0}));
        }
        let now = self.clock.now_ms();
        // `expires_ms` never passes `deadline_ms`, so either one can be due first.
        let expired = expire(
            tx,
            "grant_id IN (SELECT grant_id FROM worker_memory_grants WHERE state IN ('admitted','active') AND (deadline_ms<=?1 OR expires_ms<=?1) LIMIT ?2)",
            Value::Integer(SWEEP_ROWS),
            now,
        )?;
        let purged = tx.execute(
            "DELETE FROM worker_memory_grants WHERE grant_id IN (SELECT grant_id FROM worker_memory_grants WHERE state IN ('revoked','expired') AND ended_ms<=?1 LIMIT ?2)",
            &[
                Value::Integer(now - RETENTION_MS),
                Value::Integer(SWEEP_ROWS - expired as i64),
            ],
        )?;
        self.expired.store(expired as u64, Relaxed);
        Ok(json!({"expired": expired, "purged": purged}))
    }
    fn post_commit(&self, _: bool) {
        self.metrics.event("expired", self.expired.load(Relaxed));
    }
}

// --- Telemetry ----------------------------------------------------------------

const EVENTS: [&str; 5] = ["admitted", "issued", "revoked", "expired", "refused"];
const ACTIONS: [&str; 2] = ["search", "card"];
const OUTCOMES: [&str; 3] = ["ok", "refused", "unavailable"];
#[derive(Default)]
pub struct Metrics {
    events: [AtomicU64; 5],
    reads: [[AtomicU64; 3]; 2],
    caps: AtomicU64,
}
impl Metrics {
    /// Names outside the fixed label set (such as `replayed`) count nothing.
    pub fn event(&self, name: &str, n: u64) {
        if let Some(i) = EVENTS.iter().position(|e| *e == name) {
            self.events[i].fetch_add(n, Relaxed);
        }
    }
    pub fn cap(&self) {
        self.caps.fetch_add(1, Relaxed);
    }
    pub fn read(&self, action: &str, outcome: &str) {
        let at = |names: &[&str], name| names.iter().position(|n| *n == name);
        match (at(&ACTIONS, action), at(&OUTCOMES, outcome)) {
            (Some(a), Some(o)) => {
                self.reads[a][o].fetch_add(1, Relaxed);
            }
            _ => self.event("refused", 1),
        }
    }
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (name, n) in EVENTS.iter().zip(&self.events) {
            out += &format!(
                "brigade_hub_worker_grants_total{{event=\"{name}\"}} {}\n",
                n.load(Relaxed)
            );
        }
        for (action, row) in ACTIONS.iter().zip(&self.reads) {
            for (outcome, n) in OUTCOMES.iter().zip(row) {
                out += &format!(
                    "brigade_hub_worker_reads_total{{action=\"{action}\",outcome=\"{outcome}\"}} {}\n",
                    n.load(Relaxed)
                );
            }
        }
        out + &format!(
            "brigade_hub_worker_grant_cap_refusals_total {}\n",
            self.caps.load(Relaxed)
        )
    }
}

/// One audit line. Run identity appears only as domain-separated hashes, and
/// no bearer, digest, query or card text ever reaches it.
pub fn audit(event: &str, grant: &Json, reason: &str, time_ms: i64) -> String {
    let part = |name: &str| grant[name].as_str().unwrap_or("");
    let hash = |domain: &str, parts: &[&str]| {
        let named = parts.iter().all(|p| !p.is_empty());
        named.then(|| {
            ids::sha256_hex(
                format!("brigade.worker-memory.{domain}.v1\0{}", parts.join("\0")).as_bytes(),
            )[..24]
                .to_string()
        })
    };
    let (node, run) = (part("node_id"), part("run_id"));
    json!({"event": "worker_memory_grant", "op": event, "grant_id": grant["grant_id"],
        "run": hash("run", &[node, run]),
        "attempt": hash("attempt", &[node, run, part("attempt_id")]),
        "time_ms": time_ms, "reason": reason})
    .to_string()
}

// --- Reads --------------------------------------------------------------------

/// What a worker request came to, for the reply, the metrics and the audit line.
pub struct Served {
    pub reply: Reply,
    pub action: String,
    pub outcome: &'static str,
    pub reason: &'static str,
}
enum Stop {
    Refused(&'static str),
    Unavailable(&'static str),
    Reply(Reply),
}

/// The fields a worker may send, and the request as the store will run it:
/// the scope is always the grant's own.
fn confine(action: &str, map: &Map<String, Json>, scope: &str) -> Option<Map<String, Json>> {
    let (allowed, scope_field, scope_value): (&[&str], _, _) = match action {
        "search" => (
            &["action", "query", "limit", "scopes"],
            "scopes",
            json!([scope]),
        ),
        "card" => (
            &["action", "card_id", "scope", "revision", "offset"],
            "scope",
            json!(scope),
        ),
        _ => return None,
    };
    if map.keys().any(|k| !allowed.contains(&k.as_str()))
        || map.get(scope_field).is_some_and(|v| *v != scope_value)
    {
        return None;
    }
    let mut out = map.clone();
    out.insert(scope_field.into(), scope_value);
    if out
        .get("limit")
        .and_then(Json::as_i64)
        .is_some_and(|n| n > search::LIMIT_MAX)
    {
        out.insert("limit".into(), json!(search::LIMIT_MAX));
    }
    Some(out)
}

/// Every returned row must name the grant's scope. A hit the scanner withheld
/// carries no scope, so exactly its placeholder shape passes too.
pub(super) fn in_scope(action: &str, body: &Json, scope: &str) -> bool {
    if action == "card" {
        return body["card"]["scope"].as_str() == Some(scope);
    }
    body["matches"].as_array().is_some_and(|hits| {
        hits.iter().all(|hit| {
            let Some(hit) = hit.as_object() else {
                return false;
            };
            if hit.contains_key("blocked") {
                return hit.contains_key("card_id")
                    && hit.iter().all(|(k, v)| {
                        matches!(k.as_str(), "card_id" | "blocked" | "code") && v.is_string()
                    });
            }
            hit.get("scope").and_then(Json::as_str) == Some(scope)
        })
    })
}

impl Store {
    pub fn clock(&self) -> &ids::Clock {
        &self.clock
    }
    pub fn worker_fence(&self) -> Arc<PolicyFence> {
        self.worker_fence.clone()
    }
    pub fn admin_digest(&self) -> &str {
        &self.admin
    }
    /// The live grant behind a worker bearer, as a credential. Indexed rows on
    /// the lookup pool only: no policy document is parsed here.
    pub async fn authenticate_worker(&self, token: &str) -> Result<Credential, Reply> {
        if !valid_bearer(token) {
            return Err(refused());
        }
        let digest = ids::sha256_hex(token.as_bytes());
        let (clock, key) = (self.clock.clone(), digest.clone());
        let grant = self
            .lookups
            .submit(move |c| {
                Ok(Grant::load(&Conn(c), "g.grant_digest=?1", &[t(&key)])?
                    .filter(|g| g.serves(&key, clock.now_ms()).is_ok()))
            })
            .await
            .map_err(|_| unavailable("credential-lookup"))?
            .ok_or_else(refused)?;
        Ok(Credential::Worker {
            grant_id: grant.grant_id,
            node_id: grant.node_id,
            repo: grant.repo,
            digest,
        })
    }
    /// The grant row and its policy history in one snapshot (the pool runs each
    /// job in one transaction), so no commit slips between the two reads.
    async fn confirm(&self, grant_id: &str, digest: &str) -> Result<Grant, Stop> {
        let (fence, clock) = (self.worker_fence.clone(), self.clock.clone());
        let (id, digest) = (grant_id.to_string(), digest.to_string());
        let found = self
            .hub
            .submit(move |c| {
                let tx = Conn(c);
                let Some(g) = Grant::load(&tx, "g.grant_id=?1", &[Value::Text(id)])? else {
                    return Ok(Err("unknown_grant"));
                };
                if let Err(reason) = g.serves(&digest, clock.now_ms()) {
                    return Ok(Err(reason));
                }
                let held = fence.check(&tx, &g.node_id, &g.repo, g.policy_version)?;
                Ok(held.map(|_| g))
            })
            .await;
        match found {
            Ok(Ok(grant)) => Ok(grant),
            Ok(Err(reason)) => Err(Stop::Refused(reason)),
            Err(_) => Err(Stop::Unavailable("grant-read")),
        }
    }
    async fn fence(&self, node: &str, repo: &str, version: i64) -> Result<i64, Stop> {
        let (fence, node, repo) = (
            self.worker_fence.clone(),
            node.to_string(),
            repo.to_string(),
        );
        match self
            .hub
            .submit(move |c| fence.check(&Conn(c), &node, &repo, version))
            .await
        {
            Ok(Ok(current)) => Ok(current),
            Ok(Err(reason)) => Err(Stop::Refused(reason)),
            Err(_) => Err(Stop::Unavailable("policy-read")),
        }
    }
    /// D4 for a node that asks for a grant: a flag mismatch refuses it.
    pub async fn worker_node_refusal(&self, credential: &Credential) -> Option<Reply> {
        self.verifier_refusal(credential).await
    }
    /// Whether the current policy delegates the repository, checked before the
    /// first admission creates the grant table.
    pub async fn worker_delegated(&self, node: &str, repo: &str) -> Result<(), Reply> {
        let (node, key) = (node.to_string(), normalize_repository_key(repo));
        let delegated = self
            .hub
            .submit(move |c| {
                let tx = Conn(c);
                Ok(match current_revision(&tx)?.filter(|n| *n > 0) {
                    Some(n) => last_revoked(&tx, &node, &key, n - 1, n)?.is_none(),
                    None => false,
                })
            })
            .await
            .map_err(|_| unavailable("policy-read"))?;
        if delegated {
            Ok(())
        } else {
            Err(refused_for("policy_not_delegated"))
        }
    }
    /// The revision through which a grant's policy still holds, scanned off
    /// the writer so its transaction reads only what commits in between.
    pub async fn worker_fenced(&self, grant_id: &str, node: &str) -> Result<i64, Reply> {
        let (id, owner) = (grant_id.to_string(), node.to_string());
        let grant = self
            .hub
            .submit(move |c| {
                Ok(Selector::Id(id)
                    .load(&Conn(c))?
                    .filter(|g| g.node_id == owner))
            })
            .await
            .map_err(|_| unavailable("policy-read"))?
            .ok_or_else(|| refused_for("unknown_grant"))?;
        match self.fence(node, &grant.repo, grant.policy_version).await {
            Ok(current) => Ok(current),
            Err(Stop::Unavailable(reason)) => Err(unavailable(reason)),
            Err(Stop::Refused(reason)) => Err(refused_for(reason)),
            Err(Stop::Reply(reply)) => Err(reply),
        }
    }
    pub async fn worker_status(&self, credential: &Credential, selector: Selector) -> Reply {
        let owner = (*credential != Credential::Admin).then(|| credential.principal().to_string());
        let now_ms = self.clock.now_ms();
        let fence = self.worker_fence.clone();
        let found = self
            .hub
            .submit(move |c| {
                let tx = Conn(c);
                let grant = selector.load(&tx)?;
                let Some(g) = grant.filter(|g| owner.as_ref().is_none_or(|id| *id == g.node_id))
                else {
                    return Ok(None);
                };
                let fenced = !g.terminal()
                    && fence
                        .check(&tx, &g.node_id, &g.repo, g.policy_version)?
                        .is_ok();
                Ok(Some(g.public(now_ms, fenced)))
            })
            .await;
        match found {
            Ok(Some(grant)) => Reply::new(200, json!({"grant": grant})),
            Ok(None) => not_found(),
            Err(_) => unavailable("grant-read"),
        }
    }

    /// `search` or `card` for a worker credential. It never reaches the
    /// retrieval history or the read counts, which live in the callers this
    /// bypasses.
    pub async fn worker_read(&self, credential: &Credential, body: &[u8]) -> Served {
        let mut action = String::new();
        let (reply, outcome, reason) = match self.serve(credential, body, &mut action).await {
            Ok(reply) => (reply, "ok", ""),
            Err(Stop::Reply(reply)) if reply.status < 500 => (reply, "ok", "request"),
            Err(Stop::Reply(reply)) => (reply, "unavailable", "store"),
            Err(Stop::Refused(reason)) => (refused(), "refused", reason),
            Err(Stop::Unavailable(reason)) => (unavailable(reason), "unavailable", reason),
        };
        Served {
            reply,
            action,
            outcome,
            reason,
        }
    }
    async fn serve(
        &self,
        credential: &Credential,
        body: &[u8],
        action: &mut String,
    ) -> Result<Reply, Stop> {
        let Credential::Worker {
            grant_id,
            node_id,
            repo,
            digest,
        } = credential
        else {
            return Err(Stop::Refused("not_a_worker"));
        };
        let raw: Json = serde_json::from_slice(body)
            .map_err(|_| Stop::Reply(invalid("body must be a JSON object")))?;
        let map = raw
            .as_object()
            .ok_or_else(|| Stop::Reply(invalid("body must be a JSON object")))?;
        *action = map
            .get("action")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        let scope = format!("repo:{repo}");
        let map = confine(action, map, &scope).ok_or(Stop::Refused("request_not_allowed"))?;

        let grant = self.confirm(grant_id, digest).await?;

        let node = Credential::Node {
            id: node_id.clone(),
            digest: grant.node_generation.clone(),
        };
        let reply = self.worker_snapshot(node, action, map, &scope).await?;

        self.confirm(grant_id, digest).await?;
        match reply.status {
            200 if in_scope(action, &reply.body, &scope) => Ok(reply),
            200 => Err(Stop::Refused("scope_mismatch")),
            403 => Err(Stop::Refused("node_read_refused")),
            _ => Err(Stop::Reply(reply)),
        }
    }
    /// One read-only memory snapshot, under the pool's 2 s progress handler,
    /// with the delegating node's own rights.
    async fn worker_snapshot(
        &self,
        node: Credential,
        action: &str,
        map: Map<String, Json>,
        scope: &str,
    ) -> Result<Reply, Stop> {
        let request = if action == "search" {
            let mut request = search::parse(&map).map_err(Stop::Reply)?;
            request.weights = self.rrf;
            // Hits enter a prompt, so each passes the scanner. This is a local
            // prompt load, not connector egress.
            request.prompt = true;
            request.push = false;
            Some(request)
        } else {
            None
        };
        let (snapshot, scanner) = (self.index.current(), self.scanner.clone());
        let (now_ms, scope) = (self.clock.now_ms(), scope.to_string());
        self.readers
            .submit(move |c| {
                let tx = Conn(c);
                if verifier::check(&tx, &node)?.is_some()
                    || !auth::has_right(&tx, &node, Some(&scope), "read")?
                {
                    return Ok(refused());
                }
                match request {
                    Some(request) => search::run(&tx, &node, &request, &snapshot, scanner.as_ref()),
                    None => reads(
                        &tx,
                        &node,
                        "card",
                        &map,
                        now_ms,
                        scanner.describe(),
                        snapshot.indexed_seq,
                    ),
                }
            })
            .await
            .map_err(|_| Stop::Unavailable("memory-reader-timeout"))
    }
}
pub fn unavailable(reason: &str) -> Reply {
    Reply::new(503, json!({"error": "hub busy", "reason": reason}))
}
