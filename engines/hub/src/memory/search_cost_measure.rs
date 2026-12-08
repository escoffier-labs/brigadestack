//! Opt-in timing of ranked lexical search and its read and scan components.
use crate::memory::tests::{ADMIN_TOKEN, Hub, NODE_TOKEN};
use crate::memory::{Conn, Credential, ReadTx, Store, scan, search};
use rusqlite::types::Value;
use serde_json::{Value as Json, json};
use std::time::{Duration, Instant};

const LIMIT: usize = 20;
const ROUNDS: usize = 50;
const TOPICS: [&str; 10] = [
    "orchard", "bakery", "garden", "harbor", "library", "market", "museum", "park", "studio",
    "theater",
];

async fn seed(hub: &Hub, cards: usize) {
    let prose = "The morning crew checks the shelves and sorts the supplies. In the afternoon,                  the next crew notes what moved and leaves the workbench ready for the next shift.\n"
        .repeat(12);
    let mut seq = 0;
    for card in 0..cards {
        let topic = TOPICS[card / 10 % TOPICS.len()];
        let text = format!(
            "---\ntitle: {topic} shift notes\ndescription: Daily work log\ntags: [schedule, supplies]\n---\nThis entry records shift {card}.\n{prose}"
        );
        let reply = hub
            .call(
                ADMIN_TOKEN,
                json!({
                    "action": "import",
                    "scope": format!("repo:example/shift-{}", card % 10),
                    "card_id": format!("shift-{card}"),
                    "text": text,
                    "client_event_id": hub.id(),
                }),
            )
            .await;
        assert_eq!(reply.status, 201, "import {card}: {:?}", reply.body);
        seq = reply.body["event"]["seq"].as_i64().unwrap();
    }
    let store = hub.store.as_ref().unwrap();
    let snapshot = store.index.wait(seq, crate::memory::MIN_SEQ_WAIT).await;
    assert_eq!(snapshot.indexed_seq, seq);
    assert_eq!(snapshot.scopes().len(), 10);
    assert_eq!(snapshot.live(&[true; 10]).len(), cards);
}

#[derive(Default)]
struct Parts {
    mask: Duration,
    blobs: Duration,
    scan: Duration,
}

async fn measure_parts(
    store: &Store,
    credential: &Credential,
    hits: Vec<Json>,
    push: bool,
    cards: usize,
) -> Parts {
    let scanner = store.scanner.clone();
    let params = [
        Value::Text(scanner.describe().1.unwrap()),
        Value::Text(credential.principal().into()),
        Value::Text(credential.class().into()),
    ];
    store
        .readers
        .submit(move |db| {
            let tx = Conn(db);
            let mut parts = Parts::default();
            if push {
                let start = Instant::now();
                // Same join and bindings as search::push_mask.
                let rows = tx.query(
                    &format!(
                        "SELECT c.scope,c.card_id,c.revision,c.content_hash FROM memory_cards c JOIN memory_card_revisions r ON r.scope=c.scope AND r.card_id=c.card_id AND r.revision=c.revision JOIN memory_scans s ON s.content_hash=c.content_hash WHERE c.state='live' AND {} AND r.scan_state='clean' AND s.ruleset_version=?1 AND s.state='clean'",
                        search::push_trust_sql(2)
                    ),
                    &params,
                )?;
                parts.mask = start.elapsed();
                assert_eq!(rows.len(), cards, "live clean push heads");
            }
            for hit in hits {
                let hash = hit["content_hash"].as_str().unwrap();
                let start = Instant::now();
                // Same query and UTF-8 conversion as search::blob.
                let rows = tx.query(
                    "SELECT bytes FROM memory_blobs WHERE content_hash=?1",
                    &[Value::Text(hash.into())],
                )?;
                let body = match rows.first().map(|row| &row[0]) {
                    Some(Value::Blob(bytes)) => String::from_utf8_lossy(bytes).into_owned(),
                    Some(Value::Text(text)) => text.clone(),
                    _ => panic!("search hit has no body"),
                };
                parts.blobs += start.elapsed();

                let card_id = hit["card_id"].as_str().unwrap().to_owned();
                let title = hit["title"].as_str().unwrap().to_owned();
                let summary = hit["summary"].as_str().unwrap().to_owned();
                let tags = hit["tags"].as_array().unwrap();
                let start = Instant::now();
                let tags = tags
                    .iter()
                    .map(|tag| tag.as_str().unwrap())
                    .collect::<Vec<_>>()
                    .join("\n");
                let scanned = scan::prompt_hit(
                    scanner.as_ref(),
                    &card_id,
                    hit,
                    &[&title, &summary, &tags, &body],
                    push,
                );
                parts.scan += start.elapsed();
                assert!(scanned.get("blocked").is_none(), "{scanned}");
            }
            Ok(parts)
        })
        .await
        .unwrap()
}

#[derive(Default)]
struct Samples {
    requests: Vec<Duration>,
    hits: Vec<Vec<Json>>,
}

impl Samples {
    async fn report(mut self, store: &Store, credential: &Credential, case: &str, cards: usize) {
        let total: Duration = self.requests.iter().sum();
        self.requests.sort_unstable();
        let percentile = |p: usize| self.requests[(p * ROUNDS).div_ceil(100) - 1];
        print!(
            "search_cost cards={cards} case={case} requests={} hits_per_request={LIMIT} p50_ms={:.4} p99_ms={:.4}",
            self.requests.len(),
            percentile(50).as_secs_f64() * 1000.0,
            percentile(99).as_secs_f64() * 1000.0,
        );
        if case != "explicit" {
            let mut parts = Parts::default();
            for hits in self.hits {
                let sample = measure_parts(store, credential, hits, case == "push", cards).await;
                parts.mask += sample.mask;
                parts.blobs += sample.blobs;
                parts.scan += sample.scan;
            }
            for (name, time) in [
                ("blob", parts.blobs),
                ("prompt_hit", parts.scan),
                ("push_mask_sql", parts.mask),
            ] {
                print!(
                    " {name}_mean_ms={:.4} {name}_share_pct={:.2}",
                    time.as_secs_f64() * 1000.0 / ROUNDS as f64,
                    time.as_secs_f64() * 100.0 / total.as_secs_f64(),
                );
            }
        }
        println!();
    }
}

#[tokio::test]
#[ignore = "host-dependent search cost measurement"]
async fn search_cost() {
    const CASES: [&str; 3] = ["explicit", "prompt", "push"];

    for cards in [1_000, 10_000] {
        let hub = Hub::with(scan::bundled(), None);
        seed(&hub, cards).await;
        let store = hub.store.as_ref().unwrap();
        let credential = store.authenticate(NODE_TOKEN).await.unwrap();
        let mut samples: [Samples; CASES.len()] = std::array::from_fn(|_| Samples::default());

        // Warm each query and rotate request order across consecutive rounds.
        // Replay the component calls after sampling to avoid warming request caches.
        for round in 0..TOPICS.len() + ROUNDS {
            for offset in 0..CASES.len() {
                let i = (round + offset) % CASES.len();
                let case = CASES[i];
                let query = json!({
                    "query": TOPICS[round % TOPICS.len()],
                    "mode": "lexical",
                    "query_source": case,
                    "limit": LIMIT,
                });
                let start = Instant::now();
                let reply = store
                    .search_ranked(&credential, query.as_object().unwrap(), false)
                    .await;
                let elapsed = start.elapsed();
                assert_eq!(reply.status, 200, "{:?}", reply.body);
                assert_eq!(reply.body["match_count"], cards / TOPICS.len());
                assert_eq!(reply.body["retrieval"]["stale"], false);
                let hits = reply.body["matches"].as_array().unwrap();
                assert_eq!(hits.len(), LIMIT);
                assert!(hits.iter().all(|hit| hit.get("blocked").is_none()));
                if round >= TOPICS.len() {
                    samples[i].requests.push(elapsed);
                    if case != "explicit" {
                        samples[i].hits.push(hits.clone());
                    }
                }
            }
        }
        for (case, samples) in CASES.into_iter().zip(samples) {
            samples.report(store, &credential, case, cards).await;
        }
    }
}
