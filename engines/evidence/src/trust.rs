use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::EvidenceError;
use crate::archive::map_sqlite_error;
use crate::ingest::{
    BusyRetryOptions, append_idempotent_provenance_event, append_provenance_event,
    replace_provenance_projections, retry_on_busy, utc_rfc3339_now,
};
use crate::paths::LEGACY_ENGINE_SCHEME;
use crate::provenance::{
    Envelope, EvidenceInput, HASH_ALGORITHM, META_KEY_PROVENANCE_CONTENT_DIGEST,
    META_KEY_PROVENANCE_CONTENT_SCOPE, META_KEY_PROVENANCE_MODALITY, META_KEY_PROVENANCE_ORIGIN,
    META_KEY_PROVENANCE_TRUST_LABEL, RAW_SCOPE, content_sha256, decode_metadata,
    inspect_item_integrity, new_evidence_envelope, parse_retainable_envelope, validate_envelope,
};
use crate::security::{constant_time_eq, go_json_bytes, hex_decode, hex_encode, hmac_sha256_hex};

pub const CAPABILITY_DOMAIN: &[u8] = b"brigade.authority.capability.v1\0";
pub const CAPABILITY_HANDOFF_KIND: &str = "brigade.authority.capability-handoff.v1";
pub const CAPABILITY_VERSION: i64 = 1;
const MAX_HANDOFF_BYTES: u64 = 64 * 1024;
const MAX_BACKFILL_EVIDENCE: usize = 32;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TrustTransition {
    pub to_label: String,
    pub mark_injection_clean: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustCapability {
    pub v: i64,
    pub item_id: String,
    pub from_digest: String,
    pub transition: TrustTransition,
    pub nonce: String,
    pub expiry: i64,
    pub mint_meta: Option<Map<String, Value>>,
    pub mac: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CapabilityHandoff {
    pub v: i64,
    pub kind: String,
    pub secret: String,
    pub capability: Option<TrustCapability>,
}

#[derive(Debug, Clone, Default)]
pub struct TrustReviewOpts {
    pub mark_injection_clean: bool,
    pub capability: Option<TrustCapability>,
    pub capability_secret: Vec<u8>,
}

/// Builds the canonical JSON bytes hashed into the capability MAC.
/// `mint_meta` and `mac` are excluded so Python, Go, and Rust share one encoding.
pub fn capability_mac_input(cap: &TrustCapability) -> Result<Vec<u8>, EvidenceError> {
    let mut transition = Map::new();
    transition.insert(
        "mark_injection_clean".to_string(),
        Value::Bool(cap.transition.mark_injection_clean),
    );
    transition.insert(
        "to_label".to_string(),
        Value::String(cap.transition.to_label.clone()),
    );

    let mut body = Map::new();
    body.insert("v".to_string(), json!(cap.v));
    body.insert("item_id".to_string(), Value::String(cap.item_id.clone()));
    body.insert(
        "from_digest".to_string(),
        Value::String(cap.from_digest.to_lowercase()),
    );
    body.insert("transition".to_string(), Value::Object(transition));
    body.insert("nonce".to_string(), Value::String(cap.nonce.clone()));
    body.insert("expiry".to_string(), json!(cap.expiry));

    go_json_bytes(&Value::Object(body), false)
        .map_err(|err| EvidenceError::InvalidInput(format!("trust capability is malformed: {err}")))
}

pub fn mac_capability(secret: &[u8], payload: &[u8]) -> String {
    hmac_sha256_hex(secret, &[CAPABILITY_DOMAIN, payload])
}

pub fn parse_capability_json(raw: &str) -> Result<TrustCapability, EvidenceError> {
    serde_json::from_str::<TrustCapability>(raw)
        .map_err(|err| EvidenceError::InvalidInput(format!("trust capability is malformed: {err}")))
}

pub fn parse_handoff(raw: &[u8]) -> Result<CapabilityHandoff, EvidenceError> {
    let handoff: CapabilityHandoff = serde_json::from_slice(raw).map_err(|err| {
        EvidenceError::InvalidInput(format!("capability hand-off is malformed: {err}"))
    })?;
    if handoff.v != 1 || handoff.kind != CAPABILITY_HANDOFF_KIND {
        return Err(EvidenceError::InvalidInput(format!(
            "capability hand-off is not {CAPABILITY_HANDOFF_KIND}"
        )));
    }
    if handoff.secret.is_empty() || handoff.capability.is_none() {
        return Err(EvidenceError::InvalidInput(
            "capability hand-off is missing secret or capability".to_string(),
        ));
    }
    let decoded = hex_decode(&handoff.secret).map_err(|_| {
        EvidenceError::InvalidInput("capability hand-off secret must be 32 bytes".to_string())
    })?;
    if decoded.len() != 32 {
        return Err(EvidenceError::InvalidInput(
            "capability hand-off secret must be 32 bytes".to_string(),
        ));
    }
    Ok(handoff)
}

/// Reads the parent-minted stdin hand-off document (bounded to 64 KiB).
/// Empty stdin returns `Ok(None)`.
pub fn read_capability_handoff<R: Read>(
    reader: R,
) -> Result<Option<CapabilityHandoff>, EvidenceError> {
    let mut raw = Vec::new();
    reader
        .take(MAX_HANDOFF_BYTES)
        .read_to_end(&mut raw)
        .map_err(|err| {
            EvidenceError::InvalidInput(format!("capability hand-off read failed: {err}"))
        })?;
    let trimmed = trim_ascii_whitespace(&raw);
    if trimmed.is_empty() {
        return Ok(None);
    }
    parse_handoff(trimmed).map(Some)
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Reports whether process stdin can hold a parent-minted capability hand-off.
/// A character device (`/dev/null`, a PTY, a TTY) cannot.
pub fn process_stdin_carries_handoff_pipe() -> bool {
    #[cfg(unix)]
    {
        use std::fs::File;
        use std::mem::ManuallyDrop;
        use std::os::fd::FromRawFd;
        use std::os::unix::fs::MetadataExt;
        // SAFETY: fd 0 is process stdin; ManuallyDrop ensures we never close it.
        let stdin_file = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
        let Ok(meta) = stdin_file.metadata() else {
            return false;
        };
        const S_IFMT: u32 = 0o170000;
        const S_IFCHR: u32 = 0o020000;
        (meta.mode() & S_IFMT) != S_IFCHR
    }
    #[cfg(not(unix))]
    {
        use std::io::IsTerminal;
        !std::io::stdin().is_terminal()
    }
}

pub fn verify_trust_capability(
    secret: &[u8],
    cap: Option<&TrustCapability>,
    item_id: &str,
    from_digest: &str,
    to_label: &str,
    mark_injection_clean: bool,
    now_unix: i64,
) -> Result<(), EvidenceError> {
    let Some(cap) = cap else {
        return Err(EvidenceError::InvalidInput(
            "trust capability is required".to_string(),
        ));
    };
    if secret.is_empty() {
        return Err(EvidenceError::InvalidInput(
            "trust capability secret is missing".to_string(),
        ));
    }
    if cap.v != CAPABILITY_VERSION {
        return Err(EvidenceError::InvalidInput(
            "trust capability version is not 1".to_string(),
        ));
    }
    let payload = capability_mac_input(cap)?;
    let expected = mac_capability(secret, &payload);
    let actual = cap.mac.to_lowercase();
    if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
        return Err(EvidenceError::InvalidInput(
            "trust capability MAC is invalid".to_string(),
        ));
    }
    if now_unix >= cap.expiry {
        return Err(EvidenceError::InvalidInput(
            "trust capability has expired".to_string(),
        ));
    }
    if cap.item_id != item_id {
        return Err(EvidenceError::InvalidInput(
            "trust capability item_id does not match the requested item".to_string(),
        ));
    }
    if cap.from_digest.to_lowercase() != from_digest.to_lowercase() {
        return Err(EvidenceError::InvalidInput(
            "trust capability from_digest does not match the requested digest".to_string(),
        ));
    }
    if cap.transition.to_label != to_label {
        return Err(EvidenceError::InvalidInput(
            "trust capability to_label does not match the requested transition".to_string(),
        ));
    }
    if cap.transition.mark_injection_clean != mark_injection_clean {
        return Err(EvidenceError::InvalidInput(
            "trust capability mark_injection_clean does not match the requested transition"
                .to_string(),
        ));
    }
    if cap.nonce.len() < 16 {
        return Err(EvidenceError::InvalidInput(
            "trust capability nonce is malformed".to_string(),
        ));
    }
    Ok(())
}

/// Mints a valid operator trust capability (primarily for tests and parity tools).
#[allow(clippy::too_many_arguments)]
pub fn mint_trust_capability(
    secret: &[u8],
    item_id: &str,
    from_digest: &str,
    to_label: &str,
    mark_injection_clean: bool,
    ttl_seconds: i64,
    now_unix: i64,
    nonce: Option<&str>,
) -> Result<TrustCapability, EvidenceError> {
    if secret.len() != 32 {
        return Err(EvidenceError::InvalidInput(
            "capability secret must be 32 bytes".to_string(),
        ));
    }
    let ttl = if ttl_seconds <= 0 { 120 } else { ttl_seconds };
    let nonce_str = match nonce {
        Some(n) => n.to_string(),
        None => {
            use sha2::{Digest, Sha256};
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let digest = Sha256::digest(format!("{item_id}:{from_digest}:{nanos}").as_bytes());
            hex_encode(&digest[..16])
        }
    };
    let mut mint_meta = Map::new();
    mint_meta.insert("pid".to_string(), json!(std::process::id()));
    mint_meta.insert("time".to_string(), json!(now_unix));

    let mut cap = TrustCapability {
        v: CAPABILITY_VERSION,
        item_id: item_id.to_string(),
        from_digest: from_digest.to_lowercase(),
        transition: TrustTransition {
            to_label: to_label.to_string(),
            mark_injection_clean,
        },
        nonce: nonce_str,
        expiry: now_unix + ttl,
        mint_meta: Some(mint_meta),
        mac: String::new(),
    };
    let payload = capability_mac_input(&cap)?;
    cap.mac = mac_capability(secret, &payload);
    Ok(cap)
}

/// Encodes a parent-to-engine stdin hand-off JSON document.
pub fn encode_handoff(secret: &[u8], cap: &TrustCapability) -> Result<Vec<u8>, EvidenceError> {
    let payload = json!({
        "v": 1,
        "kind": CAPABILITY_HANDOFF_KIND,
        "secret": hex_encode(secret),
        "capability": cap,
    });
    go_json_bytes(&payload, false)
        .map_err(|err| EvidenceError::InvalidInput(format!("encode hand-off: {err}")))
}

fn current_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn resolve_item_id(conn: &Connection, item_id: &str) -> Result<String, EvidenceError> {
    if let Some(id) = conn
        .query_row("select id from items where id = ?1", [item_id], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(|err| map_sqlite_error(err, "resolve item id"))?
    {
        return Ok(id);
    }
    if let Some(id) = conn
        .query_row(
            "select id from items where external_id = ?1 order by id limit 1",
            [item_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(|err| map_sqlite_error(err, "resolve item external_id"))?
    {
        return Ok(id);
    }
    Err(EvidenceError::NotFound(format!(
        "item not found: {item_id}"
    )))
}

fn consume_capability_nonce(
    tx: &Transaction<'_>,
    cap: &TrustCapability,
    item_id: &str,
    from_digest: &str,
) -> Result<(), EvidenceError> {
    let seen: Option<String> = tx
        .query_row(
            "select seen_at from used_capabilities where nonce = ?1",
            [cap.nonce.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|err| map_sqlite_error(err, "query used_capabilities"))?;
    if seen.is_some() {
        return Err(EvidenceError::InvalidInput(
            "trust capability nonce has already been used".to_string(),
        ));
    }
    let now = utc_rfc3339_now();
    if let Err(err) = tx.execute(
        "insert into used_capabilities(nonce, seen_at, item_id, from_digest) values(?1, ?2, ?3, ?4)",
        params![cap.nonce.as_str(), now.as_str(), item_id, from_digest],
    ) {
        if err.to_string().to_lowercase().contains("unique") {
            return Err(EvidenceError::InvalidInput(
                "trust capability nonce has already been used".to_string(),
            ));
        }
        return Err(map_sqlite_error(err, "insert used_capabilities"));
    }
    Ok(())
}

/// Inspects the stored item's injection status after a trust review.
pub fn inspect_stored_item_injection_status(conn: &Connection, item_id: &str) -> Option<String> {
    let resolved = resolve_item_id(conn, item_id).ok()?;
    let (text, raw_json, metadata_json): (String, String, String) = conn
        .query_row(
            "select coalesce(text,''), coalesce(raw_json,''), metadata_json from items where id = ?1",
            [resolved.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()?;
    let view = inspect_item_integrity(&text, &raw_json, &metadata_json, &[], false);
    Some(view.injection_status)
}

/// Upgrades an item's trust label and/or injection status when authorized by a
/// valid, unconsumed operator capability matching the stored and recomputed
/// `item.text.utf8.v1` digest.
pub fn review_trust(
    conn: &mut Connection,
    item_id: &str,
    expected_hash: &str,
    to_label: &str,
    operator_command: &str,
    evidence: Map<String, Value>,
    opts: TrustReviewOpts,
) -> Result<(), EvidenceError> {
    let Some(cap) = opts.capability.as_ref() else {
        return Err(EvidenceError::InvalidInput(
            "trust capability is required".to_string(),
        ));
    };
    let resolved_id = resolve_item_id(conn, item_id)?;
    let (metadata_json, text): (String, String) = conn
        .query_row(
            "select metadata_json, coalesce(text,'') from items where id = ?1",
            [resolved_id.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|err| map_sqlite_error(err, "load item for trust review"))?;
    let mut meta: Map<String, Value> = serde_json::from_str(&metadata_json)
        .map_err(|err| EvidenceError::Archive(format!("parse item metadata_json: {err}")))?;
    let Some(raw_env) = meta.get("provenance") else {
        return Err(EvidenceError::InvalidInput(format!(
            "item {resolved_id} has no provenance envelope"
        )));
    };
    let mut env = parse_retainable_envelope(raw_env).map_err(|err| {
        EvidenceError::InvalidInput(format!(
            "stored provenance envelope is not retainable: {err}"
        ))
    })?;

    let recomputed = content_sha256(&text);
    let current = env.hashes.content.as_deref().unwrap_or("");
    let want = expected_hash
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_hash.trim())
        .to_lowercase();
    if current != want || recomputed != want {
        return Err(EvidenceError::InvalidInput(
            "content hash does not match the current envelope digest".to_string(),
        ));
    }

    let from_label = env.trust.label.clone();
    let from_injection = env.trust.injection.status.clone();
    let label_changed = from_label != to_label;
    let injection_changed = opts.mark_injection_clean && from_injection != "clean";

    let now_unix = current_unix_seconds();
    if let Err(err1) = verify_trust_capability(
        &opts.capability_secret,
        Some(cap),
        &resolved_id,
        &want,
        to_label,
        opts.mark_injection_clean,
        now_unix,
    ) {
        if verify_trust_capability(
            &opts.capability_secret,
            Some(cap),
            item_id,
            &want,
            to_label,
            opts.mark_injection_clean,
            now_unix,
        )
        .is_err()
        {
            return Err(err1);
        }
    }

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| map_sqlite_error(err, "begin trust review tx"))?;
    consume_capability_nonce(&tx, cap, &resolved_id, &want)?;
    if !label_changed && !injection_changed {
        tx.commit()
            .map_err(|err| map_sqlite_error(err, "commit trust review tx"))?;
        return Ok(());
    }

    let at = utc_rfc3339_now();
    if label_changed {
        env.trust.label = to_label.to_string();
        env.trust.assigned_by = operator_command.to_string();
        env.trust.assigned_at = Some(at);
    }
    if injection_changed {
        env.trust.injection.status = "clean".to_string();
        env.trust.injection.count = 0;
        env.trust.injection.rules = Vec::new();
    }
    validate_envelope(&env).map_err(EvidenceError::InvalidInput)?;

    let content_hash = env
        .hashes
        .content
        .clone()
        .unwrap_or_else(|| content_sha256(&text));
    let env_val = serde_json::to_value(&env)
        .map_err(|err| EvidenceError::Archive(format!("serialize provenance envelope: {err}")))?;
    meta.insert("provenance".to_string(), env_val);
    let updated = serde_json::to_string(&meta)
        .map_err(|err| EvidenceError::Archive(format!("serialize item metadata_json: {err}")))?;
    tx.execute(
        "update items set metadata_json = ?1 where id = ?2",
        params![updated.as_str(), resolved_id.as_str()],
    )
    .map_err(|err| map_sqlite_error(err, "update item metadata_json"))?;
    replace_provenance_projections(&tx, &resolved_id, &env)?;

    if label_changed {
        let mut label_evidence = evidence.clone();
        label_evidence
            .entry("kind".to_string())
            .or_insert_with(|| Value::String("operator-review".to_string()));
        append_provenance_event(
            &tx,
            &resolved_id,
            &from_label,
            to_label,
            &content_hash,
            &env.hashes.content_scope,
            operator_command,
            Value::Object(label_evidence),
        )?;
    }
    if injection_changed {
        let mut inj_evidence = evidence;
        inj_evidence.insert(
            "kind".to_string(),
            Value::String("operator-injection-review".to_string()),
        );
        inj_evidence.insert(
            "from_injection_status".to_string(),
            Value::String(from_injection),
        );
        inj_evidence.insert(
            "to_injection_status".to_string(),
            Value::String("clean".to_string()),
        );
        append_provenance_event(
            &tx,
            &resolved_id,
            &env.trust.label,
            &env.trust.label,
            &content_hash,
            &env.hashes.content_scope,
            operator_command,
            Value::Object(inj_evidence),
        )?;
    }

    tx.commit()
        .map_err(|err| map_sqlite_error(err, "commit trust review tx"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct BackfillItemEvidence {
    pub item_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BackfillProvenanceResult {
    pub scanned: usize,
    pub updated: usize,
    pub skipped: usize,
    pub malformed: usize,
    pub events: usize,
    pub cursor: String,
    pub remaining: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<BackfillItemEvidence>,
}

enum BackfillOutcome {
    Skipped,
    Updated,
    Malformed,
}

/// Resumable provenance backfill matching Go `ingest.BackfillProvenance`.
pub fn backfill_provenance(
    conn: &mut Connection,
    batch_size: usize,
    after_id: &str,
) -> Result<BackfillProvenanceResult, EvidenceError> {
    retry_on_busy(
        || backfill_provenance_once(conn, batch_size, after_id),
        BusyRetryOptions::default(),
    )
}

fn backfill_provenance_once(
    conn: &mut Connection,
    batch_size: usize,
    after_id: &str,
) -> Result<BackfillProvenanceResult, EvidenceError> {
    let limit = if batch_size == 0 { 100 } else { batch_size } as i64;
    let mut result = BackfillProvenanceResult {
        cursor: after_id.to_string(),
        ..Default::default()
    };

    struct ItemRow {
        id: String,
        text: String,
        raw_hash: String,
        raw_path: String,
        source_id: String,
        collection_id: String,
        external_id: String,
    }

    let batch: Vec<ItemRow> = {
        let mut stmt = conn
            .prepare(
                "select id, coalesce(text,''), coalesce(raw_hash,''), coalesce(raw_path,''), source_id, collection_id, external_id
from items
where id > ?1
order by id
limit ?2",
            )
            .map_err(|err| map_sqlite_error(err, "prepare backfill query"))?;
        let rows = stmt
            .query_map(params![after_id, limit], |r| {
                Ok(ItemRow {
                    id: r.get(0)?,
                    text: r.get(1)?,
                    raw_hash: r.get(2)?,
                    raw_path: r.get(3)?,
                    source_id: r.get(4)?,
                    collection_id: r.get(5)?,
                    external_id: r.get(6)?,
                })
            })
            .map_err(|err| map_sqlite_error(err, "query backfill batch"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| map_sqlite_error(err, "scan backfill row"))?);
        }
        out
    };

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|err| map_sqlite_error(err, "begin backfill tx"))?;
    for row in &batch {
        result.scanned += 1;
        result.cursor = row.id.clone();
        let (outcome, events, evidence) = backfill_one_item(
            &tx,
            &row.id,
            &row.text,
            &row.raw_hash,
            &row.raw_path,
            &row.source_id,
            &row.collection_id,
            &row.external_id,
        )?;
        match outcome {
            BackfillOutcome::Updated => result.updated += 1,
            BackfillOutcome::Malformed => {
                result.malformed += 1;
                if let Some(ev) = evidence {
                    if result.evidence.len() < MAX_BACKFILL_EVIDENCE {
                        result.evidence.push(ev);
                    }
                }
            }
            BackfillOutcome::Skipped => result.skipped += 1,
        }
        result.events += events;
    }
    tx.commit()
        .map_err(|err| map_sqlite_error(err, "commit backfill tx"))?;

    let remaining: i64 = conn
        .query_row(
            "select count(*) from items where id > ?1",
            [result.cursor.as_str()],
            |r| r.get(0),
        )
        .map_err(|err| map_sqlite_error(err, "count backfill remaining"))?;
    result.remaining = remaining.max(0) as usize;
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn backfill_one_item(
    tx: &Transaction<'_>,
    item_id: &str,
    fallback_text: &str,
    raw_hash: &str,
    raw_path: &str,
    source_id: &str,
    collection_id: &str,
    external_id: &str,
) -> Result<(BackfillOutcome, usize, Option<BackfillItemEvidence>), EvidenceError> {
    let (live_meta_json, live_text): (String, String) = tx
        .query_row(
            "select metadata_json, coalesce(text,'') from items where id = ?1",
            [item_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|err| map_sqlite_error(err, "reload item for backfill"))?;
    let text = if live_text.is_empty() {
        fallback_text
    } else {
        live_text.as_str()
    };
    let mut meta = decode_metadata(&live_meta_json);
    if let Some(raw_env) = meta.get("provenance") {
        if !raw_env.is_null() {
            return match parse_retainable_envelope(raw_env) {
                Err(err) => Ok((
                    BackfillOutcome::Malformed,
                    0,
                    Some(BackfillItemEvidence {
                        item_id: item_id.to_string(),
                        reason: format!("malformed provenance: {err}"),
                    }),
                )),
                Ok(env) => {
                    if projections_complete(tx, item_id, &env) {
                        Ok((BackfillOutcome::Skipped, 0, None))
                    } else {
                        replace_provenance_projections(tx, item_id, &env)?;
                        Ok((BackfillOutcome::Updated, 0, None))
                    }
                }
            };
        }
    }

    let env = build_inferred_backfill_envelope(
        tx,
        item_id,
        text,
        raw_hash,
        source_id,
        collection_id,
        external_id,
    )?;
    let env_val = serde_json::to_value(&env)
        .map_err(|err| EvidenceError::Archive(format!("serialize inferred envelope: {err}")))?;
    meta.insert("provenance".to_string(), env_val);
    let updated = serde_json::to_string(&meta)
        .map_err(|err| EvidenceError::Archive(format!("serialize item metadata: {err}")))?;
    let affected = tx
        .execute(
            "update items set metadata_json = ?1 where id = ?2 and json_extract(metadata_json, '$.provenance') is null",
            params![updated.as_str(), item_id],
        )
        .map_err(|err| map_sqlite_error(err, "conditional backfill update"))?;
    if affected == 0 {
        let refreshed: String = tx
            .query_row(
                "select metadata_json from items where id = ?1",
                [item_id],
                |r| r.get(0),
            )
            .map_err(|err| map_sqlite_error(err, "refresh metadata_json"))?;
        let refreshed_meta = decode_metadata(&refreshed);
        let Some(raw_env) = refreshed_meta.get("provenance").filter(|v| !v.is_null()) else {
            return Ok((BackfillOutcome::Skipped, 0, None));
        };
        return match parse_retainable_envelope(raw_env) {
            Err(err) => Ok((
                BackfillOutcome::Malformed,
                0,
                Some(BackfillItemEvidence {
                    item_id: item_id.to_string(),
                    reason: format!("malformed provenance: {err}"),
                }),
            )),
            Ok(env) => {
                if projections_complete(tx, item_id, &env) {
                    Ok((BackfillOutcome::Skipped, 0, None))
                } else {
                    replace_provenance_projections(tx, item_id, &env)?;
                    Ok((BackfillOutcome::Updated, 0, None))
                }
            }
        };
    }

    replace_provenance_projections(tx, item_id, &env)?;
    let content_hash = env.hashes.content.as_deref().unwrap_or("");
    append_idempotent_provenance_event(
        tx,
        item_id,
        "",
        "unknown",
        content_hash,
        &env.hashes.content_scope,
        "ingest:ingest.BackfillProvenance",
        json!({
            "attribution": "inferred",
            "raw_path": raw_path,
        }),
    )?;
    Ok((BackfillOutcome::Updated, 1, None))
}

fn build_inferred_backfill_envelope(
    tx: &Transaction<'_>,
    item_id: &str,
    text: &str,
    raw_hash: &str,
    source_id: &str,
    collection_id: &str,
    external_id: &str,
) -> Result<Envelope, EvidenceError> {
    let source_kind: String = tx
        .query_row("select kind from sources where id = ?1", [source_id], |r| {
            r.get(0)
        })
        .optional()
        .unwrap_or(None)
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let collection_ext: String = tx
        .query_row(
            "select external_id from collections where id = ?1",
            [collection_id],
            |r| r.get(0),
        )
        .optional()
        .unwrap_or(None)
        .filter(|s: &String| !s.is_empty())
        .unwrap_or_else(|| {
            if collection_id.is_empty() {
                "unknown".to_string()
            } else {
                collection_id.to_string()
            }
        });
    let ext_id = if external_id.is_empty() {
        item_id
    } else {
        external_id
    };
    let locator = format!("{LEGACY_ENGINE_SCHEME}://{source_kind}/{collection_ext}/{ext_id}");
    let at = utc_rfc3339_now();
    let (origin, modality) = infer_origin_modality(&source_kind);
    let mut env = new_evidence_envelope(EvidenceInput {
        source_system: LEGACY_ENGINE_SCHEME,
        source_kind: &source_kind,
        source_producer: "ingest.BackfillProvenance",
        origin,
        repository_id: "unknown",
        repository_revision: None,
        session_id: None,
        session_harness: None,
        collection_id: &collection_ext,
        item_id: ext_id,
        locator_kind: "uri",
        locator_value: &locator,
        attribution: "inferred",
        modality,
        trust_label: "unknown",
        trust_assigned_by: "ingest:ingest.BackfillProvenance",
        trust_assigned_at: Some(at.clone()),
        injection_status: "pending",
        injection_rules: Vec::new(),
        text,
        raw_bytes: None,
        captured_at: Some(at.clone()),
        ingested_at: Some(at),
    })
    .map_err(EvidenceError::InvalidInput)?;

    if let Some(digest) = raw_hash.strip_prefix("sha256:") {
        if digest.len() == 64 {
            env.hashes.raw_algorithm = Some(HASH_ALGORITHM.to_string());
            env.hashes.raw_scope = Some(RAW_SCOPE.to_string());
            env.hashes.raw = Some(digest.to_string());
            validate_envelope(&env).map_err(EvidenceError::InvalidInput)?;
        }
    }
    Ok(env)
}

fn projections_complete(tx: &Transaction<'_>, item_id: &str, env: &Envelope) -> bool {
    let mut want = vec![
        (META_KEY_PROVENANCE_ORIGIN, env.origin.as_str()),
        (META_KEY_PROVENANCE_MODALITY, env.modality.as_str()),
        (META_KEY_PROVENANCE_TRUST_LABEL, env.trust.label.as_str()),
        (
            META_KEY_PROVENANCE_CONTENT_SCOPE,
            env.hashes.content_scope.as_str(),
        ),
    ];
    if let Some(content) = env.hashes.content.as_deref() {
        want.push((META_KEY_PROVENANCE_CONTENT_DIGEST, content));
    } else {
        let stale: i64 = tx
            .query_row(
                "select count(*) from item_metadata where item_id = ?1 and key = ?2",
                params![item_id, META_KEY_PROVENANCE_CONTENT_DIGEST],
                |r| r.get(0),
            )
            .unwrap_or(1);
        if stale != 0 {
            return false;
        }
    }
    for (key, value) in want {
        if value.is_empty() {
            continue;
        }
        let found: Option<i64> = tx
            .query_row(
                "select 1 from item_metadata where item_id = ?1 and key = ?2 and value = ?3",
                params![item_id, key, value],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);
        if found.is_none() {
            return false;
        }
    }
    true
}

fn infer_origin_modality(source_kind: &str) -> (&'static str, &'static str) {
    match source_kind.trim().to_lowercase().as_str() {
        "codex" | "claude" | "cursor" | "opencode" | "openclaw" | "hermes" | "pi" | "grok"
        | "brigade-memory" => ("agent-session", "tool-output"),
        "discrawl" | "gitcrawl" | "slacrawl" | "graincrawl" | "notcrawl" | "mailcrawl"
        | "telecrawl" => ("external-service", "tool-output"),
        _ => ("unknown", "unknown"),
    }
}
