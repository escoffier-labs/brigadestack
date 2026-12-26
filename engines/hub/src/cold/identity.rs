//! Native `GET /mesh/identity` handler matching `fleet_hub_http._serve_mesh_identity`
//! and `fleet_hub_identity.identity`.
use super::ColdReply;
use crate::{policy::parse_json, wire};
use rusqlite::Connection;

/// Public (unauthenticated) read of `hub_meta` (`identity` and optional `migration`).
pub fn handle_get(conn: &Connection) -> ColdReply {
    let mut stmt = match conn
        .prepare("SELECT key, value FROM hub_meta WHERE key IN ('identity', 'migration')")
    {
        Ok(s) => s,
        Err(_) => return ColdReply::error(500, "hub database error"),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(_) => return ColdReply::error(500, "hub database error"),
    };
    let mut identity_raw: Option<String> = None;
    let mut migration_raw: Option<String> = None;
    loop {
        let row = match rows.next() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let key: String = match row.get(0) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        let val: String = match row.get(1) {
            Ok(v) => v,
            Err(_) => return ColdReply::error(500, "hub database error"),
        };
        if key == "identity" {
            identity_raw = Some(val);
        } else if key == "migration" {
            migration_raw = Some(val);
        }
    }
    let Some(identity_str) = identity_raw else {
        return ColdReply::error(404, "identity not found");
    };
    let Ok(identity_val) = parse_json(&identity_str) else {
        return ColdReply::error(500, "hub database error");
    };
    if let Some(migration_str) = migration_raw {
        let Ok(migration_val) = parse_json(&migration_str) else {
            return ColdReply::error(500, "hub database error");
        };
        ColdReply::new(
            200,
            wire::object(&[
                ("identity", identity_val.to_json()),
                ("migration", migration_val.to_json()),
            ]),
        )
    } else {
        ColdReply::new(200, identity_val.to_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_missing_present_and_with_migration() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE hub_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);")
            .unwrap();
        let miss = handle_get(&conn);
        assert_eq!(miss.status, 404);
        assert_eq!(miss.body, r#"{"error": "identity not found"}"#);

        conn.execute(
            "INSERT INTO hub_meta(key, value) VALUES ('identity', ?)",
            [r#"{"hub_id":"h_abc","backend":"full"}"#],
        )
        .unwrap();
        let ok = handle_get(&conn);
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, r#"{"hub_id": "h_abc", "backend": "full"}"#);

        conn.execute(
            "INSERT INTO hub_meta(key, value) VALUES ('migration', ?)",
            [r#"{"from":"h_old"}"#],
        )
        .unwrap();
        let mig = handle_get(&conn);
        assert_eq!(mig.status, 200);
        assert_eq!(
            mig.body,
            r#"{"identity": {"hub_id": "h_abc", "backend": "full"}, "migration": {"from": "h_old"}}"#
        );
    }
}
