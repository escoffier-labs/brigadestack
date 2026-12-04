use super::{
    ids,
    tests::{ADMIN_TOKEN, Hub, digest},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::Connection;
use serde_json::{Value as Json, json};

const REPO: &str = "example.test/project/repo";
const SCOPE: &str = "repo:example.test/project/repo";

fn fresh_token() -> String {
    let mut bytes = [0; 32];
    crate::platform::random_bytes(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

fn fixture() -> (Hub, String) {
    let hub = Hub::new();
    let node = fresh_token();
    let db = Connection::open(&hub.hub).unwrap();
    db.execute_batch("
        CREATE TABLE worker_memory_admissions (
            admission_id TEXT PRIMARY KEY, decision_id TEXT, run_id TEXT, attempt_id TEXT,
            node_id TEXT, enrolled_at TEXT, generation TEXT, repo TEXT, deadline_ms INTEGER,
            created_ms INTEGER, grant_digest TEXT UNIQUE, issued_ms INTEGER, expires_ms INTEGER,
            ended_ms INTEGER, UNIQUE (decision_id, attempt_id));
        CREATE TABLE fleet_route_decisions (decision_id TEXT, reservation_id TEXT,
            origin_node TEXT, policy_version INTEGER, consumer TEXT, session_id TEXT,
            selected_machine TEXT, selected_seat TEXT, repo_identity TEXT);
        CREATE TABLE fleet_reservations (reservation_id TEXT, decision_id TEXT, node_id TEXT,
            origin_node TEXT, state TEXT, expires_at TEXT, session_id TEXT, machine TEXT, seat TEXT);
        CREATE TABLE fleet_dispatch_intents (decision_id TEXT, reservation_id TEXT, session_id TEXT,
            origin_node TEXT, target_node TEXT, state TEXT);
        INSERT INTO fleet_route_decisions VALUES
            ('decision-1','reservation-1','node-1',1,'brigade-run','run:seat:1','machine','seat','example.test/project/repo'),
            ('decision-2','reservation-2','node-1',1,'brigade-run','run:seat:2','machine','seat','example.test/project/repo');
        INSERT INTO fleet_dispatch_intents VALUES
          ('decision-1','reservation-1','run:seat:1','node-1','node-1','pending'),
          ('decision-2','reservation-2','run:seat:2','node-1','node-1','pending');
        INSERT INTO fleet_reservations VALUES
            ('reservation-1','decision-1','node-1','node-1','active','2099-01-01T00:00:00Z','run:seat:1','machine','seat'),
            ('reservation-2','decision-2','node-1','node-1','active','2099-01-01T00:00:00Z','run:seat:2','machine','seat');
    ").unwrap();
    db.execute(
        "UPDATE nodes SET token_sha256=?1 WHERE node_id='node-1'",
        [digest(&node)],
    )
    .unwrap();
    db.execute(
        "UPDATE fleet_policy_revisions SET document=?1",
        [json!({
            "memory":{"local_worker_reads":{"node-1":{"repositories":[REPO]}}}
        })
        .to_string()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO worker_memory_admissions
         SELECT 'admission-'||substr(d.decision_id,-1),d.decision_id,'run','seat:'||substr(d.decision_id,-1),
                n.node_id,n.created_at,n.token_sha256,?1,4070908800000,?2,NULL,NULL,NULL,NULL
         FROM nodes n CROSS JOIN fleet_route_decisions d WHERE n.node_id='node-1'",
        rusqlite::params![REPO, hub.now()],
    ).unwrap();
    (hub, node)
}

async fn admit(hub: &Hub, node: &str, attempt: &str) -> String {
    let admitted = hub.call(node, json!({"action":"worker_admit","run_id":"run","seat":"seat","attempt_id":attempt,"decision_id":format!("decision-{attempt}")})).await;
    assert_eq!(admitted.status, 200);
    admitted.body["admission_id"].as_str().unwrap().to_owned()
}

async fn issue(hub: &Hub, node: &str, id: &str) -> String {
    let result = hub
        .call(node, json!({"action":"worker_issue","admission_id":id}))
        .await;
    assert_eq!(result.status, 201);
    result.body["bearer"].as_str().unwrap().to_owned()
}

fn history(hub: &Hub) -> i64 {
    let db = Connection::open(hub.memory()).unwrap();
    db.query_row("SELECT count(*) FROM memory_retrieval_history", [], |r| {
        r.get(0)
    })
    .unwrap()
}

#[tokio::test]
async fn worker_reads_are_scoped_and_record_no_evidence() {
    let (hub, node) = fixture();
    assert_eq!(
        hub.put(ADMIN_TOKEN, SCOPE, "one", None, "needle\n")
            .await
            .status,
        201
    );
    assert_eq!(
        hub.put(ADMIN_TOKEN, "repo:other", "one", None, "needle\n")
            .await
            .status,
        201
    );
    let id = admit(&hub, &node, "1").await;
    let grant = issue(&hub, &node, &id).await;
    let card = hub
        .call(&grant, json!({"action":"card","card_id":"one"}))
        .await;
    assert_eq!(card.status, 200);
    assert!(card.body["card"]["scope"].as_str() == Some(SCOPE));
    assert_eq!(
        hub.call(
            &grant,
            json!({"action":"card","card_id":"one","scope":"repo:other"})
        )
        .await
        .status,
        403
    );
    let found = hub
        .call(&grant, json!({"action":"search","query":"needle"}))
        .await;
    assert_eq!(found.status, 200);
    let matches = found.body["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert!(matches[0]["scope"].as_str() == Some(SCOPE));
    let mut interactive = json!({"action":"search","query":"needle","scopes":[SCOPE],"session_id":"test","session_kind":"interactive","query_source":"explicit"});
    assert_eq!(hub.call(&grant, interactive.clone()).await.status, 403);
    for action in [
        "retrieval_search",
        "retrieval_use",
        "log",
        "put",
        "worker_issue",
        "worker_cleanup",
        "new_future_action",
    ] {
        assert_eq!(hub.call(&grant, json!({"action":action})).await.status, 403);
    }
    assert_eq!(history(&hub), 0);
    interactive["min_seq"] = json!(hub.events());
    let searched = hub.call(&node, interactive).await;
    assert_eq!(searched.status, 200);
    assert!(searched.body["search_id"].is_i64());
    let used = hub
        .call(
            &node,
            json!({"action":"retrieval_use","session_id":"test","session_kind":"interactive",
        "card_id":"one","content_hash":ids::sha256_hex(b"needle\n"),"client_event_id":hub.id()}),
        )
        .await;
    assert_eq!(used.status, 201);
    assert_eq!(history(&hub), 2);
}

#[tokio::test]
async fn worker_grant_issuance_is_once_and_cleanup_fences_delayed_issuance() {
    let (hub, node) = fixture();
    let id = admit(&hub, &node, "1").await;
    let request = json!({"action":"worker_issue","admission_id":id});
    let (a, b) = tokio::join!(
        hub.call(&node, request.clone()),
        hub.call(&node, request.clone())
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [200, 201]);
    assert_eq!(
        [&a.body, &b.body]
            .iter()
            .filter(|r| r["bearer"].is_string())
            .count(),
        1
    );
    let replay = hub.call(&node, request.clone()).await;
    assert_eq!(replay.status, 200);
    assert!(replay.body.get("bearer").is_none());
    let issued = if a.status == 201 { a.body } else { b.body };
    let grant = issued["bearer"].as_str().unwrap();
    let cleanup = hub
        .call(&node, json!({"action":"worker_cleanup","admission_id":id}))
        .await;
    assert!(cleanup.body["status"].as_str() == Some("invalidated"));
    assert_eq!(
        hub.call(grant, json!({"action":"search","query":"needle"}))
            .await
            .status,
        403
    );
    assert_eq!(hub.call(&node, request).await.status, 403);
    for (seat, attempt) in [("seat", "1"), ("seat", "2"), ("other", "1")] {
        let reply = hub
            .call(
                &node,
                json!({"action":"worker_admit","run_id":"run","seat":seat,
            "attempt_id":attempt,"decision_id":"decision-1"}),
            )
            .await;
        assert_eq!(reply.status, 403);
    }
    let id = admit(&hub, &node, "2").await;
    let cleanup = hub
        .call(&node, json!({"action":"worker_cleanup","admission_id":id}))
        .await;
    assert!(cleanup.body["status"].as_str() == Some("invalidated"));
    assert_eq!(
        hub.call(&node, json!({"action":"worker_issue","admission_id":id}))
            .await
            .status,
        403
    );
}

#[tokio::test]
async fn worker_grants_expire_and_lose_live_authority() {
    for reason in ["clock", "rotation", "node", "delegation", "dispatch"] {
        let (hub, node) = fixture();
        let id = admit(&hub, &node, "1").await;
        let grant = issue(&hub, &node, &id).await;
        let request: Json = json!({"action":"search","query":"needle"});
        assert_eq!(hub.call(&grant, request.clone()).await.status, 200);
        let db = Connection::open(&hub.hub).unwrap();
        match reason {
            "clock" => hub.set_clock(hub.now() + 3_600_000),
            "rotation" => {
                db.execute("UPDATE nodes SET token_sha256=?1", [digest(&fresh_token())])
                    .unwrap();
            }
            "node" => {
                db.execute("UPDATE nodes SET revoked_at='now'", []).unwrap();
            }
            "delegation" => {
                db.execute_batch(
                    "INSERT INTO fleet_policy_revisions VALUES (2,'removed','{}');
                    UPDATE fleet_policy_meta SET current_revision=2;
                    INSERT INTO fleet_policy_revisions SELECT 3,'restored',document
                        FROM fleet_policy_revisions WHERE revision=1;
                    UPDATE fleet_policy_meta SET current_revision=3;",
                )
                .unwrap();
            }
            _ => {
                db.execute("UPDATE fleet_reservations SET state='released'", [])
                    .unwrap();
            }
        }
        assert_eq!(hub.call(&grant, request).await.status, 403, "{reason}");
    }
}

#[tokio::test]
async fn worker_action_is_checked_before_dispatch() {
    let (hub, node) = fixture();
    let id = admit(&hub, &node, "1").await;
    let grant = issue(&hub, &node, &id).await;
    for request in [json!({}), json!({"action":false})] {
        let reply = hub.call(&grant, request).await;
        assert_eq!(reply.status, 403);
        assert!(reply.body["code"].as_str() == Some("worker_memory_refused"));
    }
}

#[tokio::test]
async fn recovery_requires_trusted_cleanup_after_any_generation_change() {
    for reenroll in [false, true] {
        let (hub, original) = fixture();
        let db = Connection::open(&hub.hub).unwrap();
        let replacement = fresh_token();
        if reenroll {
            db.execute("UPDATE nodes SET revoked_at=created_at", [])
                .unwrap();
        }
        db.execute(
            "UPDATE nodes SET token_sha256=?1,revoked_at=NULL",
            [digest(&replacement)],
        )
        .unwrap();
        let admission = json!({"action":"worker_cleanup","admission_id":"admission-1"});
        let decision = json!({"action":"worker_cleanup","decision_id":"decision-1",
            "run_id":"run","seat":"seat","attempt_id":"1"});
        let proof = json!({"action":"worker_cleanup_proof","admission_id":"admission-1"});
        let admit_old = json!({"action":"worker_admit","decision_id":"decision-1",
            "run_id":"run","seat":"seat","attempt_id":"1"});
        assert_eq!(hub.call(&replacement, admit_old.clone()).await.status, 403);
        for refused in [admission.clone(), decision.clone(), proof.clone()] {
            assert_eq!(hub.call(&replacement, refused).await.status, 403);
        }
        assert_eq!(hub.call(&original, decision.clone()).await.status, 401);
        let trusted = hub.call(ADMIN_TOKEN, decision).await;
        assert_eq!(trusted.status, 200);
        let replay = hub.call(&replacement, proof.clone()).await;
        assert_eq!(replay.status, 200);
        assert!(
            trusted.body == replay.body,
            "trusted cleanup acknowledgement changed on replay"
        );
        assert_eq!(hub.call(&replacement, proof).await.status, 200);
        assert_eq!(hub.call(&replacement, admit_old).await.status, 403);
        assert_eq!(
            hub.call(
                &replacement,
                json!({"action":"worker_issue","admission_id":"admission-1"})
            )
            .await
            .status,
            403
        );
        db.execute(
            "DELETE FROM worker_memory_admissions WHERE decision_id='decision-2'",
            [],
        )
        .unwrap();
        let legacy = json!({"action":"worker_admit","decision_id":"decision-2",
            "run_id":"run","seat":"seat","attempt_id":"2"});
        assert_eq!(hub.call(&replacement, legacy).await.status, 403);
    }
}

#[tokio::test]
async fn original_cleanup_does_not_authorize_recovery_by_replacement_generation() {
    let (hub, original) = fixture();
    let action = json!({"action":"worker_cleanup","admission_id":"admission-1"});
    let first = hub.call(&original, action.clone()).await;
    assert_eq!(first.status, 200);
    let db = Connection::open(&hub.hub).unwrap();
    let replacement = fresh_token();
    db.execute("UPDATE nodes SET token_sha256=?1", [digest(&replacement)])
        .unwrap();
    let proof = json!({"action":"worker_cleanup_proof","admission_id":"admission-1"});
    assert_eq!(hub.call(&replacement, proof.clone()).await.status, 403);
    let approved = hub.call(ADMIN_TOKEN, action).await;
    assert_eq!(approved.status, 200);
    let replay = hub.call(&replacement, proof).await;
    assert_eq!(replay.status, 200);
    assert!(
        first.body == approved.body && approved.body == replay.body,
        "cleanup proof identity changed"
    );
}
