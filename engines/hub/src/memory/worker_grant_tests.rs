use super::worker_grant::*;
use super::{Conn, Credential};
use serde_json::{Value as Json, json};

fn seen<'a>(headers: &[&'a str]) -> Presented<'a> {
    presented(headers.iter().map(|h| h.as_bytes()))
}

#[test]
fn worker_tokens_are_found_in_every_header_spelling() {
    assert_eq!(seen(&[]), Presented::Other);
    assert_eq!(seen(&["Bearer abc"]), Presented::Other);
    assert_eq!(seen(&["brw.x"]), Presented::Other, "no scheme, no token");
    for header in ["Bearer brw.x", "bearer brw.x", "  BEARER \t brw.x  "] {
        assert_eq!(seen(&[header]), Presented::Worker("brw.x"), "{header}");
    }
    assert_eq!(seen(&["Bearer a", "Bearer b"]), Presented::Duplicate);
    for headers in [
        &["Bearer a", "bearer brw.x"][..],
        &["Bearer brw.x", "Bearer brw.x"],
        &["Bearer a, Bearer brw.x"],
        &["Bearer brw.x, Basic b"],
    ] {
        assert_eq!(seen(headers), Presented::Mixed, "{headers:?}");
    }
    assert_eq!(
        presented([&b"Bearer brw.\xff"[..]].into_iter()),
        Presented::Mixed
    );
}

#[test]
fn bearers_are_256_random_bits_stored_as_a_digest() {
    let (a, digest) = mint_bearer().unwrap();
    let (b, _) = mint_bearer().unwrap();
    assert_ne!(a, b);
    assert!(valid_bearer(&a) && a.len() == 47);
    assert_eq!(digest, super::ids::sha256_hex(a.as_bytes()));
    for bad in ["brw.", "brw.short", &format!("{a}A"), &a[4..]] {
        assert!(!valid_bearer(bad));
    }
}

#[test]
fn reservation_times_must_name_a_real_instant() {
    assert_eq!(strict_utc_ms("1970-01-01T00:00:01Z"), Some(1000));
    assert_eq!(strict_utc_ms("1970-01-01T01:00:01.5+01:00"), Some(1500));
    for bad in [
        "",
        "1970-01-01T00:00:01",
        "1970-01-01 00:00:01Z",
        "1970-02-30T00:00:00Z",
        "1970-13-01T00:00:00Z",
        "1970-01-01T25:00:00Z",
        "1970-01-01T00:00:60Z",
        "1970-01-01T00:00:01.Z",
        "1970-01-01T00:00:01+0100",
        "tomorrow",
    ] {
        assert_eq!(strict_utc_ms(bad), None, "{bad}");
    }
}

#[test]
fn a_response_row_outside_the_grant_scope_is_caught() {
    let ok = |body: Json| in_scope("search", &body, "repo:a/b");
    assert!(ok(json!({"matches": []})));
    assert!(ok(json!({"matches": [{"scope": "repo:a/b"},
        {"card_id": "c", "blocked": "memory_content_blocked", "code": "x"}]})));
    assert!(!ok(json!({})));
    assert!(!ok(json!({"matches": [{"scope": "repo:a/B"}]})));
    assert!(!ok(json!({"matches": [{"card_id": "c"}]})));
    assert!(!ok(
        json!({"matches": [{"card_id": "c", "blocked": "x", "text": "leak"}]})
    ));
    assert!(!in_scope(
        "card",
        &json!({"card": {"scope": "fleet"}}),
        "repo:a/b"
    ));
}

#[test]
fn a_worker_holds_no_right_of_its_own() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    let worker = Credential::Worker {
        grant_id: "g".into(),
        node_id: "n".into(),
        repo: "a/b".into(),
        digest: "d".into(),
    };
    for right in super::auth::RIGHTS {
        // No grant table exists, so a lookup would fail rather than refuse.
        assert!(!super::auth::has_right(&Conn(&db), &worker, Some("repo:a/b"), right).unwrap());
    }
}

#[test]
fn the_fence_scans_each_revision_once_and_never_forgets_a_removal() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE fleet_policy_meta(singleton,current_revision); INSERT INTO fleet_policy_meta VALUES(1,0); CREATE TABLE fleet_policy_revisions(revision INTEGER PRIMARY KEY,document);").unwrap();
    let add = |repos: &[&str]| {
        let doc = json!({"memory": {"local_worker_reads": {"n": {"repositories": repos}}}});
        db.execute("INSERT INTO fleet_policy_revisions(revision,document) SELECT current_revision+1,?1 FROM fleet_policy_meta", [doc.to_string()]).unwrap();
        db.execute(
            "UPDATE fleet_policy_meta SET current_revision=current_revision+1",
            [],
        )
        .unwrap();
    };
    let fence = PolicyFence::default();
    let check = |version| fence.check(&Conn(&db), "n", "A/B.git", version).unwrap();
    assert!(check(1).is_err());
    (0..40).for_each(|_| add(&["a/b"]));
    assert_eq!(check(1), Ok(40));
    assert_eq!(fence.scanned("n", "a/b"), Some((1, 40, 0)));
    add(&[]);
    assert_eq!(check(1), Err("policy_revoked"));
    add(&["a/b"]);
    assert_eq!(check(1), Err("policy_revoked"));
    assert_eq!(
        check(42),
        Ok(42),
        "a later grant is not tied to the removal"
    );
    assert_eq!(check(43), Err("policy_regressed"));
    let fresh = PolicyFence::default();
    assert_eq!(
        fresh.check(&Conn(&db), "n", "a/b", 1).unwrap(),
        Err("policy_revoked"),
        "a restart forgets nothing"
    );
    db.execute("UPDATE fleet_policy_meta SET current_revision=5000", [])
        .unwrap();
    assert_eq!(
        fresh.check(&Conn(&db), "n", "a/b", 42).unwrap(),
        Err("policy_scan_limit")
    );
}

#[test]
fn an_old_cache_entry_does_not_refuse_a_newer_grant() {
    let db = rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE fleet_policy_meta(singleton,current_revision); INSERT INTO fleet_policy_meta VALUES(1,1); CREATE TABLE fleet_policy_revisions(revision INTEGER PRIMARY KEY,document);").unwrap();
    let doc = json!({"memory": {"local_worker_reads": {"n": {"repositories": ["a/b"]}}}});
    db.execute("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<1100) INSERT INTO fleet_policy_revisions SELECT i,?1 FROM n", [doc.to_string()]).unwrap();
    let fence = PolicyFence::default();
    let check = |version| fence.check(&Conn(&db), "n", "a/b", version).unwrap();
    assert_eq!(check(1), Ok(1));
    db.execute("UPDATE fleet_policy_meta SET current_revision=1100", [])
        .unwrap();
    assert_eq!(check(1), Err("policy_scan_limit"), "its own range is long");
    assert_eq!(check(1100), Ok(1100));
    assert_eq!(fence.scanned("n", "a/b"), Some((1100, 1100, 0)));
    // The next revision extends the entry rather than starting again.
    assert_eq!(check(1099), Ok(1100));
    assert_eq!(check(1100), Ok(1100));
    assert_eq!(fence.scanned("n", "a/b"), Some((1099, 1100, 0)));
}

#[test]
fn the_audit_line_hashes_the_run_and_carries_no_secret() {
    let grant = json!({"grant_id": "wmg-1", "node_id": "node-1", "run_id": "secret-run",
        "attempt_id": "cook:1"});
    let line = audit("issued", &grant, "", 5);
    assert!(!line.contains("secret-run") && !line.contains("node-1"));
    let line: Json = serde_json::from_str(&line).unwrap();
    assert_eq!(line["run"].as_str().unwrap().len(), 24);
    assert_ne!(line["run"], line["attempt"]);
}
