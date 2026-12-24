use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const PROVENANCE_SCHEMA: &str = "brigade.provenance-envelope.v1";
pub const PROVENANCE_SCHEMA_VERSION: i64 = 1;
pub const TRUST_POLICY_SCHEMA: &str = "brigade.trust-policy.v1";
pub const TRUST_POLICY_VERSION: i64 = 1;
pub const LEGACY_DISPLAY: &str = "UNKNOWN PROVENANCE - legacy item";
pub const HASH_ALGORITHM: &str = "sha256";
pub const RAW_SCOPE: &str = "exact_bytes";
pub const MAX_COMPACT_BYTES: usize = 4096;
pub const MAX_ENVELOPE_IDENTITY_BYTES: usize = 512;
pub const FORENSIC_MISMATCH_WARNING: &str =
    "integrity_mismatch: true; body revealed for forensic inspection only; trust unchanged";

pub const META_KEY_PROVENANCE_ORIGIN: &str = "provenance.origin";
pub const META_KEY_PROVENANCE_MODALITY: &str = "provenance.modality";
pub const META_KEY_PROVENANCE_TRUST_LABEL: &str = "provenance.trust_label";
pub const META_KEY_PROVENANCE_CONTENT_SCOPE: &str = "provenance.content_scope";
pub const META_KEY_PROVENANCE_CONTENT_DIGEST: &str = "provenance.content_digest";
pub const PROVENANCE_EVENT_SCHEMA: &str = "brigade.provenance-event.v1";

const ORIGINS: &[&str] = &[
    "operator-input",
    "workspace",
    "agent-session",
    "external-service",
    "external-web",
    "unknown",
];
const MODALITIES: &[&str] = &[
    "human-written",
    "model-generated",
    "tool-output",
    "external-web",
    "mixed",
    "unknown",
];
const ATTRIBUTIONS: &[&str] = &["observed", "declared", "inferred"];
const TRUST_LABELS: &[&str] = &[
    "unknown",
    "untrusted",
    "reviewed",
    "verified",
    "quarantined",
];
const INJECTION_STATUSES: &[&str] = &["clean", "flagged", "pending", "error"];
const LOCATOR_KINDS: &[&str] = &["repo-relative", "uri"];
const CONTENT_SCOPES: &[&str] = &["item.text.utf8.v1", "message.text.utf8.v1"];

const VERIFIED_SNIPPET_WINDOW: usize = 20;

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Envelope {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub schema: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub schema_version: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub source: Source,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub origin: String,
    pub repository: Option<Repository>,
    pub session: Option<Session>,
    pub collection_id: Option<String>,
    pub item_id: Option<String>,
    pub locator: Option<Locator>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub attribution: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub modality: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub trust: Trust,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub hashes: Hashes,
    pub captured_at: Option<String>,
    pub ingested_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Source {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub system: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub producer: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Repository {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub id: String,
    pub revision: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub id: Option<String>,
    pub harness: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Locator {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub kind: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Trust {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub label: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub assigned_by: String,
    pub assigned_at: Option<String>,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub trust_policy: TrustPolicy,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub injection: Injection,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TrustPolicy {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub schema: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub schema_version: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Injection {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub status: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub count: i64,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hashes {
    #[serde(deserialize_with = "deserialize_null_default")]
    pub content_algorithm: String,
    #[serde(deserialize_with = "deserialize_null_default")]
    pub content_scope: String,
    pub content: Option<String>,
    pub raw_algorithm: Option<String>,
    pub raw_scope: Option<String>,
    pub raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashMismatch {
    pub kind: String,
    pub expected: String,
    pub actual: String,
    pub scope: String,
    pub artifact: String,
}

#[derive(Debug, Clone)]
pub struct IntegrityView {
    pub envelope: Map<String, Value>,
    pub display: String,
    pub warning: String,
    pub trust_label: String,
    pub origin: String,
    pub modality: String,
    pub injection_status: String,
    pub legacy_unknown: bool,
    pub integrity_mismatch: bool,
    pub parse_error: bool,
    pub mismatches: Vec<HashMismatch>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ShowItemOpts {
    pub include_untrusted_body: bool,
    pub forensic_content: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchHint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_kind: Option<&'static str>,
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    bytes_to_lower_hex(&digest)
}

pub fn content_sha256(text: &str) -> String {
    sha256_bytes(text.as_bytes())
}

/// Returns `s` when it fits `MAX_ENVELOPE_IDENTITY_BYTES`, otherwise a
/// deterministic `sha256:<hex>` digest of its exact UTF-8 bytes.
///
/// Mirrors Go `provenance.BoundEnvelopeIdentity`.
pub fn bound_envelope_identity(s: &str) -> String {
    if s.len() <= MAX_ENVELOPE_IDENTITY_BYTES {
        s.to_string()
    } else {
        format!("sha256:{}", sha256_bytes(s.as_bytes()))
    }
}

/// Inputs for [`new_evidence_envelope`], matching Go `provenance.EvidenceInput`.
pub struct EvidenceInput<'a> {
    pub source_system: &'a str,
    pub source_kind: &'a str,
    pub source_producer: &'a str,
    pub origin: &'a str,
    pub repository_id: &'a str,
    pub repository_revision: Option<String>,
    pub session_id: Option<String>,
    pub session_harness: Option<String>,
    pub collection_id: &'a str,
    pub item_id: &'a str,
    pub locator_kind: &'a str,
    pub locator_value: &'a str,
    pub attribution: &'a str,
    pub modality: &'a str,
    pub trust_label: &'a str,
    pub trust_assigned_by: &'a str,
    pub trust_assigned_at: Option<String>,
    pub injection_status: &'a str,
    pub injection_rules: Vec<String>,
    pub text: &'a str,
    pub raw_bytes: Option<&'a [u8]>,
    pub captured_at: Option<String>,
    pub ingested_at: Option<String>,
}

/// Builds and validates a `brigade.provenance-envelope.v1` envelope for
/// persisted item/artifact/link text, matching Go `provenance.NewEvidenceEnvelope`.
pub fn new_evidence_envelope(input: EvidenceInput<'_>) -> Result<Envelope, String> {
    let content = content_sha256(input.text);
    let (raw_algorithm, raw_scope, raw_digest) = match input.raw_bytes {
        Some(raw) => (
            Some(HASH_ALGORITHM.to_string()),
            Some(RAW_SCOPE.to_string()),
            Some(sha256_bytes(raw)),
        ),
        None => (None, None, None),
    };
    let collection_id = bound_envelope_identity(input.collection_id);
    let item_id = bound_envelope_identity(input.item_id);
    let locator_value = bound_envelope_identity(input.locator_value);
    let repository_id = bound_envelope_identity(input.repository_id);
    let session_id = input.session_id.as_deref().map(bound_envelope_identity);
    let rule_count = input.injection_rules.len() as i64;

    let env = Envelope {
        schema: PROVENANCE_SCHEMA.to_string(),
        schema_version: PROVENANCE_SCHEMA_VERSION,
        source: Source {
            system: input.source_system.to_string(),
            kind: input.source_kind.to_string(),
            producer: input.source_producer.to_string(),
        },
        origin: input.origin.to_string(),
        repository: Some(Repository {
            id: repository_id,
            revision: input.repository_revision,
        }),
        session: Some(Session {
            id: session_id,
            harness: input.session_harness,
        }),
        collection_id: Some(collection_id),
        item_id: Some(item_id),
        locator: Some(Locator {
            kind: input.locator_kind.to_string(),
            value: locator_value,
        }),
        attribution: input.attribution.to_string(),
        modality: input.modality.to_string(),
        trust: Trust {
            label: input.trust_label.to_string(),
            assigned_by: input.trust_assigned_by.to_string(),
            assigned_at: input.trust_assigned_at,
            trust_policy: TrustPolicy {
                schema: TRUST_POLICY_SCHEMA.to_string(),
                schema_version: TRUST_POLICY_VERSION,
            },
            injection: Injection {
                status: input.injection_status.to_string(),
                count: rule_count,
                rules: input.injection_rules,
            },
        },
        hashes: Hashes {
            content_algorithm: HASH_ALGORITHM.to_string(),
            content_scope: "item.text.utf8.v1".to_string(),
            content: Some(content),
            raw_algorithm,
            raw_scope,
            raw: raw_digest,
        },
        captured_at: input.captured_at,
        ingested_at: input.ingested_at,
    };
    validate_envelope(&env)?;
    Ok(env)
}

fn bytes_to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Port of Go `textnorm.Normalize`: trim and collapse any Unicode whitespace runs to single ASCII space.
pub fn normalize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pending_space = false;
    for ch in s.trim().chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(' ');
        }
        pending_space = false;
        out.push(ch);
    }
    out
}

pub fn canonical_hex_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_legacy(env: &Envelope) -> bool {
    env.origin == "unknown"
        && env.modality == "unknown"
        && env.attribution == "inferred"
        && env.trust.label == "unknown"
}

fn is_legacy_unknown_envelope(env: &Envelope) -> bool {
    is_legacy(env)
        && env
            .hashes
            .content
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
}

fn is_absolute_locator(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if value.starts_with('/') {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return true;
    }
    if value.starts_with(r"\\") {
        return true;
    }
    if value.len() >= 5 && value[..5].eq_ignore_ascii_case("file:") {
        return true;
    }
    false
}

fn has_parent_segment(value: &str) -> bool {
    value.replace('\\', "/").split('/').any(|part| part == "..")
}

pub fn validate_envelope(env: &Envelope) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();
    let legacy = is_legacy(env);

    if env.schema != PROVENANCE_SCHEMA {
        errs.push(format!("schema must be \"{PROVENANCE_SCHEMA}\""));
    }
    if env.schema_version != PROVENANCE_SCHEMA_VERSION {
        errs.push(format!(
            "schema_version must be {PROVENANCE_SCHEMA_VERSION}"
        ));
    }

    if env.source.system.is_empty() {
        errs.push("source.system must be a non-empty string".to_string());
    }
    if env.source.kind.is_empty() {
        errs.push("source.kind must be a non-empty string".to_string());
    }
    if env.source.producer.is_empty() {
        errs.push("source.producer must be a non-empty string".to_string());
    }

    if !ORIGINS.contains(&env.origin.as_str()) {
        errs.push(format!("origin {:?} is not in the closed set", env.origin));
    }
    if !MODALITIES.contains(&env.modality.as_str()) {
        errs.push(format!(
            "modality {:?} is not in the closed set",
            env.modality
        ));
    }
    if !ATTRIBUTIONS.contains(&env.attribution.as_str()) {
        errs.push(format!(
            "attribution {:?} is not in the closed set",
            env.attribution
        ));
    }

    match &env.repository {
        None => {
            if !legacy {
                errs.push("repository must be an object".to_string());
            }
        }
        Some(repo) => {
            if repo.id.is_empty() {
                errs.push("repository.id must be a non-empty string".to_string());
            }
        }
    }

    if env.session.is_none() && !legacy {
        errs.push("session must be an object".to_string());
    }

    match &env.collection_id {
        None => {
            if !legacy {
                errs.push("collection_id must be a string".to_string());
            }
        }
        Some(v) => {
            if v.is_empty() && !legacy {
                errs.push("collection_id must be a non-empty string".to_string());
            }
        }
    }

    match &env.item_id {
        None => {
            if !legacy {
                errs.push("item_id must be a string".to_string());
            }
        }
        Some(v) => {
            if v.is_empty() && !legacy {
                errs.push("item_id must be a non-empty string".to_string());
            }
        }
    }

    match &env.locator {
        None => {
            if !legacy {
                errs.push("locator must be an object".to_string());
            }
        }
        Some(loc) => {
            if !LOCATOR_KINDS.contains(&loc.kind.as_str()) {
                errs.push(format!(
                    "locator.kind {:?} is not in the closed set",
                    loc.kind
                ));
            }
            if loc.value.is_empty() {
                errs.push("locator.value must be a non-empty string".to_string());
            } else if is_absolute_locator(&loc.value)
                || (loc.kind == "repo-relative" && has_parent_segment(&loc.value))
            {
                errs.push(format!(
                    "locator.value {:?} is unsafe; locator must be repo-relative or a non-file URI",
                    loc.value
                ));
            }
        }
    }

    if !TRUST_LABELS.contains(&env.trust.label.as_str()) {
        errs.push(format!(
            "trust.label {:?} is not in the closed set",
            env.trust.label
        ));
    }
    if env.trust.assigned_by.is_empty() {
        errs.push("trust.assigned_by must be a non-empty string".to_string());
    }
    if env.trust.trust_policy.schema != TRUST_POLICY_SCHEMA {
        errs.push(format!(
            "trust.trust_policy.schema must be \"{TRUST_POLICY_SCHEMA}\""
        ));
    }
    if env.trust.trust_policy.schema_version != TRUST_POLICY_VERSION {
        errs.push(format!(
            "trust.trust_policy.schema_version must be {TRUST_POLICY_VERSION}"
        ));
    }
    if !INJECTION_STATUSES.contains(&env.trust.injection.status.as_str()) {
        errs.push(format!(
            "trust.injection.status {:?} is not in the closed set",
            env.trust.injection.status
        ));
    }
    if env.trust.injection.count < 0 {
        errs.push("trust.injection.count must be a nonnegative integer".to_string());
    }
    if env.trust.injection.rules.iter().any(String::is_empty) {
        errs.push("trust.injection.rules entries must be non-empty strings".to_string());
    }

    if env.hashes.content_algorithm != HASH_ALGORITHM {
        errs.push(format!(
            "hashes.content_algorithm must be \"{HASH_ALGORITHM}\""
        ));
    }
    if !CONTENT_SCOPES.contains(&env.hashes.content_scope.as_str()) {
        errs.push(format!(
            "hashes.content_scope {:?} is not in the closed set",
            env.hashes.content_scope
        ));
    }
    match &env.hashes.content {
        None => {
            if !legacy {
                errs.push(
                    "hashes.content digest must be a bare lowercase 64-char hex string".to_string(),
                );
            }
        }
        Some(digest) => {
            if !canonical_hex_digest(digest) {
                errs.push(
                    "hashes.content digest must be a bare lowercase 64-char hex string".to_string(),
                );
            }
        }
    }

    match &env.hashes.raw {
        None => {
            if env.hashes.raw_algorithm.is_some() {
                errs.push("hashes.raw_algorithm must be null when hashes.raw is null".to_string());
            }
            if env.hashes.raw_scope.is_some() {
                errs.push("hashes.raw_scope must be null when hashes.raw is null".to_string());
            }
        }
        Some(digest) => {
            if !canonical_hex_digest(digest) {
                errs.push(
                    "hashes.raw digest must be a bare lowercase 64-char hex string".to_string(),
                );
            }
            if env.hashes.raw_algorithm.as_deref() != Some(HASH_ALGORITHM) {
                errs.push(format!("hashes.raw_algorithm must be \"{HASH_ALGORITHM}\""));
            }
            if env.hashes.raw_scope.as_deref() != Some(RAW_SCOPE) {
                errs.push(format!("hashes.raw_scope must be \"{RAW_SCOPE}\""));
            }
        }
    }

    if !errs.is_empty() {
        return Err(errs.join("; "));
    }

    let compact = serde_json::to_vec(env)
        .map_err(|err| format!("envelope compact JSON marshal failed: {err}"))?;
    if compact.len() > MAX_COMPACT_BYTES {
        return Err(format!(
            "envelope compact JSON size exceeds {MAX_COMPACT_BYTES} bytes"
        ));
    }
    Ok(())
}

pub fn parse_retainable_envelope(raw: &Value) -> Result<Envelope, String> {
    let env: Envelope = serde_json::from_value(raw.clone()).map_err(|err| err.to_string())?;
    validate_retainable_envelope(&env)?;
    Ok(env)
}

fn validate_retainable_envelope(env: &Envelope) -> Result<(), String> {
    match validate_envelope(env) {
        Ok(()) => Ok(()),
        Err(err) => {
            if env.hashes.content.is_some() {
                return Err(err);
            }
            let mut probe = env.clone();
            probe.hashes.content = Some("a".repeat(64));
            validate_envelope(&probe)
        }
    }
}

pub fn synthesize_legacy_provenance() -> (Envelope, &'static str) {
    (
        Envelope {
            schema: PROVENANCE_SCHEMA.to_string(),
            schema_version: PROVENANCE_SCHEMA_VERSION,
            source: Source {
                system: "legacy".to_string(),
                kind: "legacy".to_string(),
                producer: "legacy.read_synthesis".to_string(),
            },
            origin: "unknown".to_string(),
            repository: None,
            session: None,
            collection_id: None,
            item_id: None,
            locator: None,
            attribution: "inferred".to_string(),
            modality: "unknown".to_string(),
            trust: Trust {
                label: "unknown".to_string(),
                assigned_by: "ingest:legacy.read_synthesis".to_string(),
                assigned_at: None,
                trust_policy: TrustPolicy {
                    schema: TRUST_POLICY_SCHEMA.to_string(),
                    schema_version: TRUST_POLICY_VERSION,
                },
                injection: Injection {
                    status: "clean".to_string(),
                    count: 0,
                    rules: Vec::new(),
                },
            },
            hashes: Hashes {
                content_algorithm: HASH_ALGORITHM.to_string(),
                content_scope: "item.text.utf8.v1".to_string(),
                content: None,
                raw_algorithm: None,
                raw_scope: None,
                raw: None,
            },
            captured_at: None,
            ingested_at: None,
        },
        LEGACY_DISPLAY,
    )
}

pub fn decode_metadata(raw: &str) -> Map<String, Value> {
    if raw.trim().is_empty() {
        return Map::new();
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn envelope_to_map(env: &Envelope) -> Map<String, Value> {
    match serde_json::to_value(env) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn value_to_map(v: &Value) -> Map<String, Value> {
    match v {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    }
}

fn map_field<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a Map<String, Value>> {
    m.get(key).and_then(Value::as_object)
}

fn string_field(m: &Map<String, Value>, key: &str) -> String {
    match m.get(key) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

struct DigestRef {
    raw: String,
    present: bool,
    valid: bool,
}

fn inspect_digest(m: Option<&Map<String, Value>>, key: &str) -> DigestRef {
    let Some(map) = m else {
        return DigestRef {
            raw: String::new(),
            present: false,
            valid: false,
        };
    };
    match map.get(key) {
        None | Some(Value::Null) => DigestRef {
            raw: String::new(),
            present: false,
            valid: false,
        },
        Some(Value::String(s)) => {
            if s.is_empty() {
                DigestRef {
                    raw: String::new(),
                    present: false,
                    valid: false,
                }
            } else {
                DigestRef {
                    raw: s.clone(),
                    present: true,
                    valid: canonical_hex_digest(s),
                }
            }
        }
        Some(_) => DigestRef {
            raw: String::new(),
            present: true,
            valid: false,
        },
    }
}

pub fn inspect_item_integrity(
    text: &str,
    raw_json: &str,
    metadata_json: &str,
    artifacts: &[Map<String, Value>],
    verify_artifact_bodies: bool,
) -> IntegrityView {
    let metadata = decode_metadata(metadata_json);
    inspect_decoded_item_integrity(text, raw_json, &metadata, artifacts, verify_artifact_bodies)
}

pub fn inspect_decoded_item_integrity(
    text: &str,
    raw_json: &str,
    metadata: &Map<String, Value>,
    artifacts: &[Map<String, Value>],
    verify_artifact_bodies: bool,
) -> IntegrityView {
    let mut view = resolve_read_envelope(metadata);
    view.mismatches = verify_materialized_hashes(
        text,
        raw_json,
        &view.envelope,
        artifacts,
        verify_artifact_bodies,
    );
    view.integrity_mismatch = !view.mismatches.is_empty();
    view
}

pub fn resolve_read_envelope(metadata: &Map<String, Value>) -> IntegrityView {
    let mut view = IntegrityView {
        envelope: Map::new(),
        display: String::new(),
        warning: String::new(),
        trust_label: "unknown".to_string(),
        origin: "unknown".to_string(),
        modality: "unknown".to_string(),
        injection_status: String::new(),
        legacy_unknown: false,
        integrity_mismatch: false,
        parse_error: false,
        mismatches: Vec::new(),
    };

    let raw = match metadata.get("provenance") {
        None | Some(Value::Null) => {
            let (env, banner) = synthesize_legacy_provenance();
            view.envelope = envelope_to_map(&env);
            view.display = banner.to_string();
            view.legacy_unknown = true;
            view.trust_label = env.trust.label;
            view.origin = env.origin;
            view.modality = env.modality;
            view.injection_status = env.trust.injection.status;
            return view;
        }
        Some(v) => v,
    };

    let env_map = value_to_map(raw);
    view.origin = string_field(&env_map, "origin");
    view.modality = string_field(&env_map, "modality");
    if let Some(trust) = map_field(&env_map, "trust") {
        let label = string_field(trust, "label");
        if !label.is_empty() {
            view.trust_label = label;
        }
    }
    view.envelope = env_map;

    match parse_retainable_envelope(raw) {
        Err(err) => {
            view.parse_error = true;
            view.warning = format!("malformed provenance: {err}");
            view.injection_status.clear();
        }
        Ok(parsed) => {
            view.legacy_unknown = is_legacy_unknown_envelope(&parsed);
            view.trust_label = parsed.trust.label;
            view.origin = parsed.origin;
            view.modality = parsed.modality;
            view.injection_status = parsed.trust.injection.status;
        }
    }

    if view.trust_label.is_empty() {
        view.trust_label = "unknown".to_string();
    }
    if view.legacy_unknown && view.display.is_empty() {
        view.display = LEGACY_DISPLAY.to_string();
    }
    view
}

pub fn verify_materialized_hashes(
    text: &str,
    raw_json: &str,
    env_map: &Map<String, Value>,
    artifacts: &[Map<String, Value>],
    verify_artifact_bodies: bool,
) -> Vec<HashMismatch> {
    let mut out = Vec::new();
    let hashes = map_field(env_map, "hashes");

    let content = inspect_digest(hashes, "content");
    if content.present {
        let actual = content_sha256(text);
        if !content.valid || actual != content.raw {
            let scope = hashes
                .map(|h| string_field(h, "content_scope"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "item.text.utf8.v1".to_string());
            out.push(HashMismatch {
                kind: "content".to_string(),
                expected: content.raw,
                actual,
                scope,
                artifact: String::new(),
            });
        }
    }

    let raw = inspect_digest(hashes, "raw");
    if raw.present && !raw_json.is_empty() {
        let actual = sha256_bytes(raw_json.as_bytes());
        if !raw.valid || actual != raw.raw {
            let scope = hashes
                .map(|h| string_field(h, "raw_scope"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| RAW_SCOPE.to_string());
            out.push(HashMismatch {
                kind: "raw".to_string(),
                expected: raw.raw,
                actual,
                scope,
                artifact: String::new(),
            });
        }
    }

    if !verify_artifact_bodies {
        return out;
    }

    for art in artifacts {
        let Some(art_text) = art.get("text").and_then(Value::as_str) else {
            continue;
        };
        if art_text.trim().is_empty() {
            continue;
        }
        let id = art
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let mut meta = art
            .get("metadata_json")
            .and_then(Value::as_str)
            .map(decode_metadata)
            .unwrap_or_default();
        if let Some(raw_meta) = art.get("metadata") {
            let mapped = value_to_map(raw_meta);
            if !mapped.is_empty() {
                meta = mapped;
            }
        }
        if let Some(raw_env) = meta.get("provenance").filter(|v| !v.is_null()) {
            let art_env = value_to_map(raw_env);
            let art_hashes = map_field(&art_env, "hashes");
            let c = inspect_digest(art_hashes, "content");
            if c.present {
                let actual = content_sha256(art_text);
                if !c.valid || actual != c.raw {
                    let scope = art_hashes
                        .map(|h| string_field(h, "content_scope"))
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "item.text.utf8.v1".to_string());
                    out.push(HashMismatch {
                        kind: "artifact".to_string(),
                        expected: c.raw,
                        actual,
                        scope,
                        artifact: id.clone(),
                    });
                }
            }
        }

        let stored = art
            .get("content_hash")
            .and_then(Value::as_str)
            .unwrap_or("");
        let computed_text = sha256_bytes(normalize_text(art_text).as_bytes());
        let Some(want) = stored.strip_prefix("sha256:") else {
            out.push(HashMismatch {
                kind: "artifact".to_string(),
                expected: stored.to_string(),
                actual: computed_text,
                scope: "artifact.content_hash".to_string(),
                artifact: id,
            });
            continue;
        };
        if !canonical_hex_digest(want) {
            out.push(HashMismatch {
                kind: "artifact".to_string(),
                expected: stored.to_string(),
                actual: computed_text,
                scope: "artifact.content_hash".to_string(),
                artifact: id,
            });
            continue;
        }
        if computed_text != want {
            out.push(HashMismatch {
                kind: "artifact".to_string(),
                expected: want.to_string(),
                actual: computed_text,
                scope: "artifact.content_hash".to_string(),
                artifact: id,
            });
        }
    }

    out
}

pub fn injection_blocks_forensic(status: &str) -> bool {
    status != "clean"
}

pub fn forensic_reveal_allowed(view: &IntegrityView, opts: ShowItemOpts) -> bool {
    if view.parse_error {
        return false;
    }
    opts.forensic_content && !injection_blocks_forensic(&view.injection_status)
}

pub fn content_eligible(view: &IntegrityView) -> bool {
    if view.parse_error || view.integrity_mismatch || view.legacy_unknown {
        return false;
    }
    if view.trust_label == "unknown" || view.trust_label == "quarantined" {
        return false;
    }
    view.injection_status == "clean"
}

pub fn should_omit_integrity_body(view: &IntegrityView, opts: ShowItemOpts) -> bool {
    if view.parse_error {
        return true;
    }
    if view.integrity_mismatch && !forensic_reveal_allowed(view, opts) {
        return true;
    }
    if view.legacy_unknown && !forensic_reveal_allowed(view, opts) {
        return true;
    }
    false
}

pub fn should_omit_content_body(view: &IntegrityView, opts: ShowItemOpts) -> bool {
    if should_omit_integrity_body(view, opts) {
        return true;
    }
    if content_eligible(view) {
        return false;
    }
    if forensic_reveal_allowed(view, opts) {
        return false;
    }
    !opts.include_untrusted_body
}

pub fn attach_integrity_fields(out: &mut Map<String, Value>, view: &IntegrityView) {
    out.insert(
        "provenance".to_string(),
        Value::Object(view.envelope.clone()),
    );
    out.insert(
        "integrity_mismatch".to_string(),
        Value::Bool(view.integrity_mismatch),
    );
    if !view.origin.is_empty() {
        out.insert("origin".to_string(), Value::String(view.origin.clone()));
    }
    if !view.modality.is_empty() {
        out.insert("modality".to_string(), Value::String(view.modality.clone()));
    }
    if !view.trust_label.is_empty() {
        out.insert(
            "trust_label".to_string(),
            Value::String(view.trust_label.clone()),
        );
    }
    if !view.display.is_empty() {
        out.insert(
            "provenance_display".to_string(),
            Value::String(view.display.clone()),
        );
    }
    if !view.warning.is_empty() {
        out.insert(
            "provenance_warning".to_string(),
            Value::String(view.warning.clone()),
        );
    }
}

pub fn codex_search_hint(metadata: &Map<String, Value>) -> Option<SearchHint> {
    let tool_kind = metadata
        .get("name")
        .and_then(Value::as_str)
        .and_then(|name| match name {
            "exec_command" => Some("shell"),
            "apply_patch" => Some("file_edit"),
            _ => None,
        });
    let payload_kind = metadata
        .get("payload_type")
        .and_then(Value::as_str)
        .and_then(|pt| match pt {
            "message" => Some("message"),
            "function_call" | "custom_tool_call" => Some("tool_call"),
            "function_call_output" | "custom_tool_call_output" => Some("tool_result"),
            "file_change" => Some("file_change"),
            "reasoning" => Some("reasoning"),
            _ => None,
        });
    if tool_kind.is_none() && payload_kind.is_none() {
        return None;
    }
    Some(SearchHint {
        tool_kind,
        payload_kind,
    })
}

struct SearchQueryTerm {
    value: String,
    prefix: bool,
}

fn search_query_terms(query: &str) -> Vec<SearchQueryTerm> {
    let mut terms = Vec::new();
    for mut field in query.split_whitespace() {
        let mut prefix = false;
        if field.len() > 1 && field.ends_with('*') {
            prefix = true;
            field = &field[..field.len() - 1];
        }
        let cleaned = field.trim_matches('"').to_lowercase();
        if cleaned.is_empty() {
            continue;
        }
        terms.push(SearchQueryTerm {
            value: cleaned,
            prefix,
        });
    }
    terms
}

/// Rebuilds a search snippet from verified item text so a modified or stale FTS
/// row cannot inject snippet wording (parity with Go `verifiedSnippet`).
pub fn verified_snippet(text: &str, query: &str) -> String {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return String::new();
    }
    let terms = search_query_terms(query);
    let mut marked = vec![false; tokens.len()];
    let mut first_hit: Option<usize> = None;
    for (i, token) in tokens.iter().enumerate() {
        let folded = token.to_lowercase();
        for term in &terms {
            if (term.prefix && folded.starts_with(&term.value)) || folded == term.value {
                marked[i] = true;
                if first_hit.is_none() {
                    first_hit = Some(i);
                }
                break;
            }
        }
    }
    let (start, end) = if tokens.len() > VERIFIED_SNIPPET_WINDOW {
        let mut start = 0usize;
        if let Some(hit) = first_hit {
            start = hit.saturating_sub(VERIFIED_SNIPPET_WINDOW / 4);
            if start + VERIFIED_SNIPPET_WINDOW > tokens.len() {
                start = tokens.len() - VERIFIED_SNIPPET_WINDOW;
            }
        }
        let end = (start + VERIFIED_SNIPPET_WINDOW).min(tokens.len());
        (start, end)
    } else {
        (0, tokens.len())
    };

    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    for i in start..end {
        if i > start {
            out.push(' ');
        }
        if marked[i] {
            out.push('[');
            out.push_str(tokens[i]);
            out.push(']');
        } else {
            out.push_str(tokens[i]);
        }
    }
    if end < tokens.len() {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_synthesis_is_ineligible_and_omits_by_default() {
        let meta = decode_metadata("{}");
        let view = inspect_decoded_item_integrity("hello", "{}", &meta, &[], false);
        assert!(view.legacy_unknown);
        assert_eq!(view.display, LEGACY_DISPLAY);
        assert!(!content_eligible(&view));
        assert!(should_omit_content_body(&view, ShowItemOpts::default()));
        assert!(!should_omit_content_body(
            &view,
            ShowItemOpts {
                include_untrusted_body: false,
                forensic_content: true,
            }
        ));
    }

    #[test]
    fn verified_snippet_marks_exact_and_prefix_terms() {
        let s = verified_snippet("alpha beta gamma delta", "bet* delta");
        assert_eq!(s, "alpha [beta] gamma [delta]");
    }

    #[test]
    fn content_hash_mismatch_marks_integrity_mismatch() {
        let env = json!({
            "provenance": {
                "schema": PROVENANCE_SCHEMA,
                "schema_version": 1,
                "source": {"system": "brigade", "kind": "codex", "producer": "test"},
                "origin": "agent-session",
                "repository": {"id": "org/repo", "revision": null},
                "session": {"id": "s1", "harness": "codex"},
                "collection_id": "c1",
                "item_id": "i1",
                "locator": {"kind": "uri", "value": "codex://s1/1"},
                "attribution": "observed",
                "modality": "tool-output",
                "trust": {
                    "label": "reviewed",
                    "assigned_by": "op",
                    "assigned_at": null,
                    "trust_policy": {"schema": TRUST_POLICY_SCHEMA, "schema_version": 1},
                    "injection": {"status": "clean", "count": 0, "rules": []}
                },
                "hashes": {
                    "content_algorithm": "sha256",
                    "content_scope": "item.text.utf8.v1",
                    "content": "0".repeat(64),
                    "raw_algorithm": null,
                    "raw_scope": null,
                    "raw": null
                },
                "captured_at": null,
                "ingested_at": null
            }
        });
        let view = inspect_item_integrity("tampered text", "{}", &env.to_string(), &[], false);
        assert!(view.integrity_mismatch);
        assert!(!content_eligible(&view));
        assert!(should_omit_integrity_body(&view, ShowItemOpts::default()));
        assert!(!should_omit_integrity_body(
            &view,
            ShowItemOpts {
                include_untrusted_body: false,
                forensic_content: true,
            }
        ));
    }

    #[test]
    fn codex_hints_match_go_enum_mapping() {
        let m = decode_metadata(r#"{"name":"exec_command","payload_type":"function_call"}"#);
        let hint = codex_search_hint(&m).unwrap();
        assert_eq!(hint.tool_kind, Some("shell"));
        assert_eq!(hint.payload_kind, Some("tool_call"));
    }
}
