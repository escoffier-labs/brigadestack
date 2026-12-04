//! Read-only memory grants for admitted local worker attempts.
use super::{Conn, Credential, Reply, Store, auth, error, ids, reads, search};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde_json::{Map, Value as Json, json};
use std::time::{Duration, Instant};

pub const PREFIX: &str = "brw.";

fn refused() -> Reply {
    error(
        403,
        "worker_memory_refused",
        "worker memory authority is unavailable",
    )
}

fn unavailable() -> Reply {
    error(
        503,
        "worker_memory_unavailable",
        "worker memory authority could not be checked",
    )
}

fn field<'a>(map: &'a Map<String, Json>, name: &str) -> Option<&'a str> {
    map.get(name)?.as_str().filter(|v| {
        !v.is_empty()
            && v.len() <= 128
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
    })
}

fn policy_allows(db: &Connection, node: &str, repo: &str) -> rusqlite::Result<bool> {
    let policy = super::ops::Authority::read(&Conn(db))?.policy_document;
    Ok(policy["memory"]["local_worker_reads"][node]["repositories"]
        .as_array()
        .is_some_and(|repos| repos.iter().any(|v| v.as_str() == Some(repo))))
}

struct Admission {
    id: String,
    node: String,
    generation: String,
    repo: String,
    run: String,
    attempt: String,
    deadline: i64,
    ended: Option<i64>,
    issued: Option<i64>,
    expires: Option<i64>,
}

impl Admission {
    fn load(db: &Connection, key: &str, worker: bool) -> rusqlite::Result<Option<Self>> {
        let column = if worker {
            "grant_digest"
        } else {
            "admission_id"
        };
        db.query_row(
            &format!("SELECT admission_id,node_id,generation,repo,run_id,attempt_id,deadline_ms,ended_ms,issued_ms,expires_ms FROM worker_memory_admissions WHERE {column}=?1"),
            [key],
            |r| Ok(Self {
                id:r.get(0)?, node:r.get(1)?, generation:r.get(2)?, repo:r.get(3)?,
                run:r.get(4)?, attempt:r.get(5)?, deadline:r.get(6)?, ended:r.get(7)?,
                issued:r.get(8)?, expires:r.get(9)?,
            }),
        ).optional()
    }

    fn live(&self, db: &Connection, now: i64) -> rusqlite::Result<bool> {
        if self.ended.is_some() || self.deadline <= now || self.expires.is_some_and(|t| t <= now) {
            return Ok(false);
        }
        let live: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM worker_memory_admissions a
             JOIN nodes n ON n.node_id=a.node_id AND n.created_at=a.enrolled_at
               AND n.token_sha256=a.generation AND n.revoked_at IS NULL
             JOIN fleet_route_decisions d ON d.decision_id=a.decision_id
             JOIN fleet_reservations r ON r.reservation_id=d.reservation_id AND r.decision_id=d.decision_id
             JOIN fleet_policy_meta m ON m.singleton=1 AND m.current_revision>=d.policy_version
             WHERE a.admission_id=?1 AND r.state='active'
               AND CAST((julianday(r.expires_at)-2440587.5)*86400000 AS INTEGER)>?2
               AND m.current_revision-d.policy_version+1=(
                 SELECT count(*) FROM fleet_policy_revisions p
                 WHERE p.revision BETWEEN d.policy_version AND m.current_revision
                   AND EXISTS (SELECT 1
                     FROM json_each(p.document, '$.memory.local_worker_reads') delegated
                     JOIN json_each(delegated.value, '$.repositories') repo
                     WHERE delegated.key=a.node_id AND repo.value=a.repo)))",
            params![self.id, now], |r| r.get(0),
        )?;
        Ok(live)
    }

    fn audit(&self, reason: &str, now: i64) {
        let correlate = |kind: &str, value: &str| {
            ids::sha256_hex(
                format!("brigade.worker.audit:{kind}\0{}\0{value}", self.node).as_bytes(),
            )[..24]
                .to_owned()
        };
        eprintln!(
            "worker_memory grant={} run={} attempt={} time_ms={} reason={}",
            self.id,
            correlate("run", &self.run),
            correlate("attempt", &format!("{}\0{}", self.run, self.attempt)),
            now,
            reason
        );
    }
}

fn dispatch_fields(map: &Map<String, Json>) -> Option<(&str, &str, &str, &str)> {
    let decision = field(map, "decision_id")?;
    let run = field(map, "run_id")?;
    let seat = field(map, "seat")?;
    let attempt = field(map, "attempt_id")?;
    let number = attempt.parse::<u64>().ok()?;
    (map.len() == 5 && !seat.contains(':') && number > 0 && number.to_string() == attempt)
        .then_some((decision, run, seat, attempt))
}

fn admit(
    db: &Connection,
    node: &str,
    digest: &str,
    map: &Map<String, Json>,
    now: i64,
) -> rusqlite::Result<Reply> {
    let Some((decision, run, seat, attempt)) = dispatch_fields(map) else {
        return Ok(refused());
    };
    let qualified = format!("{seat}:{attempt}");
    let found: Option<(String, String)> = db.query_row(
        "SELECT a.admission_id,a.repo FROM worker_memory_admissions a
         JOIN fleet_route_decisions d ON d.decision_id=a.decision_id
         JOIN fleet_reservations r ON r.reservation_id=d.reservation_id AND r.decision_id=d.decision_id
         JOIN fleet_dispatch_intents i ON i.decision_id=d.decision_id AND i.reservation_id=r.reservation_id
         JOIN nodes n ON n.node_id=a.node_id AND n.node_id=r.node_id
           AND n.node_id=d.origin_node AND n.node_id=r.origin_node AND n.created_at=a.enrolled_at
         JOIN fleet_policy_meta m ON m.current_revision=d.policy_version AND m.singleton=1
         WHERE d.decision_id=?1 AND n.node_id=?2 AND n.token_sha256=?3 AND a.generation=?3
           AND n.revoked_at IS NULL AND a.run_id=?4 AND d.selected_seat=?5 AND r.seat=?5 AND a.attempt_id=?6
           AND a.ended_ms IS NULL AND a.deadline_ms>?7
           AND d.consumer='brigade-run' AND r.state='active' AND d.session_id=r.session_id
           AND i.session_id=d.session_id AND i.origin_node=n.node_id AND i.target_node=n.node_id
           AND i.state='pending' AND d.selected_machine=r.machine AND a.repo=d.repo_identity
           AND CAST((julianday(r.expires_at)-2440587.5)*86400000 AS INTEGER)>?7",
        params![decision,node,digest,run,seat,qualified,now],
        |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?;
    let Some((id, repo)) = found else {
        return Ok(refused());
    };
    if !ids::valid_scope(&format!("repo:{repo}")) || !policy_allows(db, node, &repo)? {
        return Ok(refused());
    }
    Ok(Reply::new(200, json!({"admission_id":id})))
}

fn cleanup(
    db: &Connection,
    credential: &Credential,
    map: &Map<String, Json>,
    now: i64,
    proof_only: bool,
) -> rusqlite::Result<Reply> {
    let (column, key) = if let Some(id) = field(map, "admission_id").filter(|_| map.len() == 2) {
        ("admission_id", id)
    } else if let Some((decision, _, _, _)) = dispatch_fields(map) {
        ("decision_id", decision)
    } else {
        return Ok(refused());
    };
    let found = db.query_row(
        &format!("SELECT a.admission_id,a.node_id,a.enrolled_at,a.generation,a.decision_id,a.run_id,a.attempt_id,
                         a.ended_ms,r.state,i.state
                  FROM worker_memory_admissions a
                  JOIN fleet_route_decisions d ON d.decision_id=a.decision_id AND d.origin_node=a.node_id
                  JOIN fleet_reservations r ON r.reservation_id=d.reservation_id AND r.decision_id=d.decision_id
                    AND r.session_id=d.session_id AND r.node_id=a.node_id AND r.origin_node=a.node_id
                  JOIN fleet_dispatch_intents i ON i.decision_id=d.decision_id AND i.reservation_id=r.reservation_id
                    AND i.session_id=d.session_id AND i.origin_node=a.node_id AND i.target_node=a.node_id
                  WHERE a.{column}=?1 AND d.selected_machine=r.machine AND d.selected_seat=r.seat
                    AND d.consumer='brigade-run' AND d.repo_identity=a.repo
                    AND substr(a.attempt_id,1,length(r.seat)+1)=r.seat||':'"),
        [key],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,
                r.get::<_,String>(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,r.get::<_,Option<i64>>(7)?,
                r.get::<_,String>(8)?,r.get::<_,String>(9)?)),
    ).optional()?;
    let Some((
        id,
        node,
        enrolled,
        generation,
        decision,
        run,
        qualified,
        ended,
        reservation,
        intent,
    )) = found
    else {
        return Ok(refused());
    };
    let Some((seat, attempt)) = qualified.split_once(':') else {
        return Ok(refused());
    };
    if column == "decision_id"
        && dispatch_fields(map) != Some((decision.as_str(), run.as_str(), seat, attempt))
    {
        return Ok(refused());
    }
    if (ended.is_some() && (reservation != "released" || intent != "released"))
        || (ended.is_none() && (reservation == "released" || intent == "released"))
    {
        return Ok(refused());
    }
    // The tombstone stores the server end time. Its sign records whether trusted
    // Hub cleanup authorized recovery across credential generations.
    let Some(ended_at) = ended
        .unwrap_or(now)
        .checked_abs()
        .filter(|value| *value > 0)
    else {
        return Ok(refused());
    };
    let trusted = ended.is_some_and(|value| value < 0);
    let authorize_recovery = match credential {
        Credential::Admin if !proof_only => true,
        Credential::Node { id: caller, digest } if caller == &node => {
            let live: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM nodes WHERE node_id=?1 AND token_sha256=?2 AND revoked_at IS NULL
                   AND (?3 OR created_at=?4))",
                params![node,digest,proof_only,enrolled],
                |r| r.get(0),
            )?;
            if !live || (proof_only && !trusted) || (!proof_only && digest != &generation) {
                return Ok(refused());
            }
            trusted
        }
        _ => return Ok(refused()),
    };
    if !proof_only {
        let tombstone = if authorize_recovery {
            -ended_at
        } else {
            ended_at
        };
        db.execute(
            "UPDATE worker_memory_admissions SET ended_ms=?2 WHERE admission_id=?1",
            params![id, tombstone],
        )?;
        release_decision(db, &decision)?;
    }
    Ok(Reply::new(
        200,
        json!({
            "status":"invalidated","admission_id":id,"node_id":node,"enrolled_at":enrolled,
            "decision_id":decision,"run_id":run,"seat":seat,"attempt_id":attempt,"ended_ms":ended_at
        }),
    ))
}

fn release_decision(db: &Connection, decision: &str) -> rusqlite::Result<()> {
    db.execute(
        "UPDATE fleet_reservations SET state='released' WHERE decision_id=?1",
        [decision],
    )?;
    db.execute(
        "UPDATE fleet_dispatch_intents SET state='released' WHERE decision_id=?1",
        [decision],
    )?;
    Ok(())
}

fn supervise(
    db: &Connection,
    credential: &Credential,
    map: &Map<String, Json>,
    now: i64,
    action: &str,
) -> rusqlite::Result<Reply> {
    if action == "worker_admit" {
        return match credential {
            Credential::Node { id, digest } => admit(db, id, digest, map, now),
            _ => Ok(refused()),
        };
    }
    if matches!(action, "worker_cleanup" | "worker_cleanup_proof") {
        return cleanup(db, credential, map, now, action == "worker_cleanup_proof");
    }
    if action == "worker_identity" {
        if let Credential::Node { id, digest } = credential {
            let enrolled: Option<String> = db.query_row(
                "SELECT created_at FROM nodes WHERE node_id=?1 AND token_sha256=?2 AND revoked_at IS NULL",
                params![id,digest], |r| r.get(0),
            ).optional()?;
            if let Some(enrolled) = enrolled.filter(|_| map.len() == 1) {
                return Ok(Reply::new(
                    200,
                    json!({"node_id":id,"enrolled_at":enrolled}),
                ));
            }
        }
        return Ok(refused());
    }
    let Some(id) = field(map, "admission_id") else {
        return Ok(refused());
    };
    if map.len() != 2 {
        return Ok(refused());
    }
    let Some(admission) = Admission::load(db, id, false)? else {
        return Ok(refused());
    };
    let current_generation = match credential {
        Credential::Node { id: node, digest } => {
            let live_node: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM nodes n JOIN worker_memory_admissions a
                   ON a.node_id=n.node_id AND a.enrolled_at=n.created_at
                 WHERE a.admission_id=?1 AND n.node_id=?2 AND n.token_sha256=?3 AND n.revoked_at IS NULL)",
                params![id, node, digest],
                |r| r.get(0),
            )?;
            if !live_node {
                return Ok(refused());
            }
            digest
        }
        _ => return Ok(refused()),
    };
    if current_generation != &admission.generation || !admission.live(db, now)? {
        return Ok(refused());
    }
    if admission.issued.is_some() {
        return Ok(Reply::new(
            200,
            json!({"status":"issued","admission_id":id}),
        ));
    }
    let mut entropy = [0u8; 32];
    if crate::platform::random_bytes(&mut entropy).is_err() {
        return Ok(unavailable());
    }
    let token = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(entropy));
    db.execute(
        "UPDATE worker_memory_admissions SET grant_digest=?2, issued_ms=?3, expires_ms=?4
         WHERE admission_id=?1",
        params![
            id,
            ids::sha256_hex(token.as_bytes()),
            now,
            admission.deadline.min(now + 3_600_000)
        ],
    )?;
    Ok(Reply::new(
        201,
        json!({"status":"issued","admission_id":id,"bearer":token}),
    ))
}

impl Store {
    pub(super) async fn worker_action(
        &self,
        credential: &Credential,
        mut map: Map<String, Json>,
    ) -> Reply {
        let Some(action) = map.get("action").and_then(Json::as_str).map(str::to_owned) else {
            return refused();
        };
        let worker = matches!(credential, Credential::Worker { .. });
        if worker && !matches!(action.as_str(), "search" | "card") {
            return refused();
        }
        // Bound the number of queued tasks that can hold the authority lock.
        let Ok(_turn) = tokio::time::timeout(Duration::from_secs(2), self.worker_turn.lock()).await
        else {
            return unavailable();
        };
        let key = credential.clone();
        let hub = self.worker_hub_path.clone();
        let memory = self.memory_path.clone();
        let clock = self.clock.clone();
        let snapshot = self.index.current();
        let scanner = self.scanner.clone();
        let result = tokio::task::spawn_blocking(move || -> rusqlite::Result<Reply> {
            let mut db = Connection::open_with_flags(hub, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.busy_timeout(Duration::from_millis(250))?;
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let now = clock.now_ms();
            if !worker {
                let reply = supervise(&tx, &key, &map, now, &action)?;
                let reason = match (action.as_str(), reply.status) {
                    ("worker_issue", 201) => Some("issued"),
                    ("worker_cleanup", 200) => Some("ended"),
                    _ => None,
                };
                let audit = if let Some(reason) = reason {
                    let id = if let Some(id) = field(&map, "admission_id") {
                        Some(id.to_owned())
                    } else if let Some(decision) = field(&map, "decision_id") {
                        tx.query_row(
                            "SELECT admission_id FROM worker_memory_admissions WHERE decision_id=?1",
                            [decision],
                            |row| row.get::<_, String>(0),
                        ).optional()?
                    } else {
                        None
                    };
                    match id {
                        Some(id) => Admission::load(&tx, &id, false)?.map(|admission| (admission, reason)),
                        None => None,
                    }
                } else {
                    None
                };
                tx.commit()?;
                if let Some((admission, reason)) = audit {
                    admission.audit(reason, now);
                }
                return Ok(reply);
            }
            let Credential::Worker { digest } = key else {
                return Ok(refused());
            };
            let Some(admission) = Admission::load(&tx, &digest, true)? else {
                return Ok(refused());
            };
            if !admission.live(&tx, now)? {
                return Ok(refused());
            }
            // The Hub write reservation fences revocation and policy changes
            // for the lifetime of this single read-only memory snapshot.
            let mut cards = Connection::open_with_flags(memory, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let deadline = Instant::now() + Duration::from_secs(2);
            cards.progress_handler(1000, Some(move || Instant::now() >= deadline))?;
            let cards = cards.transaction()?;
            let scope = format!("repo:{}", admission.repo);
            let node = Credential::Node {
                id: admission.node.clone(),
                digest: admission.generation.clone(),
            };
            if super::verifier::check(&Conn(&cards), &node)?.is_some()
                || !auth::has_right(&Conn(&cards), &node, Some(&scope), "read")?
            {
                return Ok(refused());
            }
            let reply = if action == "search" {
                if map
                    .keys()
                    .any(|k| !["action", "query", "limit", "scopes"].contains(&k.as_str()))
                    || map.get("scopes").is_some_and(|v| *v != json!([scope]))
                {
                    return Ok(refused());
                }
                map.insert("scopes".into(), json!([scope]));
                let request = match search::parse(&map) {
                    Ok(r) => r,
                    Err(e) => return Ok(e),
                };
                let reply =
                    search::run(&Conn(&cards), &node, &request, &snapshot, scanner.as_ref())?;
                if reply.status == 200
                    && !reply.body["matches"].as_array().is_some_and(|rows| {
                        rows.iter().all(|row| row["scope"].as_str() == Some(&scope))
                    })
                {
                    return Ok(refused());
                }
                reply
            } else {
                if map.keys().any(|k| {
                    !["action", "card_id", "scope", "revision", "offset"].contains(&k.as_str())
                }) || map.get("scope").is_some_and(|v| v.as_str() != Some(&scope))
                {
                    return Ok(refused());
                }
                map.insert("scope".into(), json!(scope));
                let reply = reads(
                    &Conn(&cards),
                    &node,
                    "card",
                    &map,
                    now,
                    scanner.describe(),
                    snapshot.indexed_seq,
                )?;
                if reply.status == 200 && reply.body["card"]["scope"].as_str() != Some(&scope) {
                    return Ok(refused());
                }
                reply
            };
            if !admission.live(&tx, clock.now_ms())? {
                return Ok(refused());
            }
            Ok(reply)
        })
        .await;
        match result {
            Ok(Ok(reply)) => reply,
            _ => unavailable(),
        }
    }
}
