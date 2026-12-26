//! Native `GET /master-roster` handler matching `fleet_hub_master_roster.read`.
use super::ColdReply;
use crate::{policy::parse_json, wire};
use rusqlite::Connection;

/// Serve `GET /master-roster` on a query-only connection in a single snapshot.
/// Caller must already have been verified as an enrolled node (not admin) with
/// a matching single `X-Brigade-Node-Id` header.
pub fn handle_get(conn: &Connection, node_id: &str) -> ColdReply {
    let mut stmt = match conn.prepare(
        "SELECT revision, document, digest, published_by, published_at \
         FROM fleet_master_roster_revisions ORDER BY revision DESC LIMIT 1",
    ) {
        Ok(s) => s,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let row = match rows.next() {
        Ok(Some(r)) => r,
        Ok(None) => return ColdReply::error(404, "no master roster published"),
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let revision: i64 = match row.get(0) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let document_raw: String = match row.get(1) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let digest: String = match row.get(2) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let published_by: String = match row.get(3) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let published_at: String = match row.get(4) {
        Ok(v) => v,
        Err(_) => return ColdReply::error(500, "master roster database error"),
    };
    let Ok(document) = parse_json(&document_raw) else {
        return ColdReply::error(500, "invalid stored master roster");
    };
    ColdReply::new(
        200,
        wire::object(&[
            ("revision", revision.to_string()),
            ("sha256", wire::quote(&digest)),
            ("published_by", wire::quote(&published_by)),
            ("published_at", wire::quote(&published_at)),
            ("node_id", wire::quote(node_id)),
            ("document", document.to_json()),
        ]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_roster_empty_and_latest_revision() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE fleet_master_roster_revisions (
                revision INTEGER PRIMARY KEY,
                document TEXT NOT NULL,
                digest TEXT NOT NULL,
                published_by TEXT NOT NULL,
                published_at TEXT NOT NULL
            );",
        )
        .unwrap();
        let miss = handle_get(&conn, "node-1");
        assert_eq!(miss.status, 404);
        assert_eq!(miss.body, r#"{"error": "no master roster published"}"#);

        conn.execute(
            "INSERT INTO fleet_master_roster_revisions VALUES (2, '{\"seats\":[]}', 'sha256:abc', 'admin', '2026-01-01T00:00:00Z')",
            [],
        )
        .unwrap();
        let ok = handle_get(&conn, "node-1");
        assert_eq!(ok.status, 200);
        assert_eq!(
            ok.body,
            r#"{"revision": 2, "sha256": "sha256:abc", "published_by": "admin", "published_at": "2026-01-01T00:00:00Z", "node_id": "node-1", "document": {"seats": []}}"#
        );
    }
}
