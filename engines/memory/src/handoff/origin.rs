//! Content-bound local origin stamps, independent of agent-authored Markdown
//! (`src/brigade/handoff_origin.py`).
//!
//! The signing process and receipt key are trusted. This is a MAC boundary
//! against text-only forgery, not an isolation boundary against an agent with
//! shell access.

use super::rules::sha256_hex;
use crate::pyjson::{self, Style};
use crate::{Error, Result, fsio};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

pub const SCHEMA: &str = "brigade.handoff-origin.v1";
pub const UNSTAMPED_CLAIM_SCHEMA: &str = "brigade.unstamped-origin.v1";
pub const KEY_NAME: &str = "receipt-signing-key";
pub const SESSION_KINDS: [&str; 5] = ["interactive", "worker", "cron", "subagent", "unknown"];
const MAX_SIDECAR_BYTES: usize = 16_384;
const MAX_KEY_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    pub session_kind: String,
    pub untrusted_tools: Option<bool>,
    pub harness: String,
    pub host: String,
}

impl Origin {
    pub fn allows_automatic_filing(&self) -> bool {
        self.session_kind == "interactive" && self.untrusted_tools == Some(false)
    }

    pub fn to_json(&self) -> Value {
        json!({
            "session_kind": self.session_kind,
            "untrusted_tools": self.untrusted_tools,
            "harness": self.harness,
            "host": self.host,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedStamp {
    pub sidecar: PathBuf,
    pub consumed: PathBuf,
    pub unstamped: bool,
}

impl VerifiedStamp {
    pub fn claim(&self) -> bool {
        if self.unstamped {
            let Some(state_dir) = self.consumed.parent().and_then(Path::parent) else {
                return false;
            };
            if fs::create_dir_all(state_dir).is_err() {
                return false;
            }
            if !claim_marker(&self.consumed, "") {
                return false;
            }
            // A writer may publish its stamp between the check and this claim.
            match fs::symlink_metadata(&self.sidecar) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => true,
                _ => {
                    let _ = fs::remove_file(&self.consumed);
                    false
                }
            }
        } else {
            claim_marker(&self.consumed, "")
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOrigin {
    pub origin: Origin,
    pub stamp: VerifiedStamp,
    pub unstamped: bool,
    pub causal_receipt_digest: Option<String>,
}

impl VerifiedOrigin {
    pub fn allows_automatic_filing(&self) -> bool {
        self.origin.allows_automatic_filing()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewDraft {
    pub code: String,
    pub promote_cards: bool,
    pub route_documents: bool,
}

impl ReviewDraft {
    pub fn to_json(&self) -> Value {
        json!({
            "code": self.code,
            "promote_cards": self.promote_cards,
            "route_documents": self.route_documents,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReviewDraft {
    pub review: ReviewDraft,
    pub stamp: VerifiedStamp,
}

#[derive(Debug)]
pub enum ReadHandoffError {
    Linked,
    TooLarge(u64),
    Io(io::Error),
}

impl std::fmt::Display for ReadHandoffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Linked => f.write_str("linked handoff"),
            Self::TooLarge(_) => f.write_str("handoff exceeds the automatic inspection limit"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ReadHandoffError {}

/// Tooling state outside the writer inbox, keyed by the full resolved handoff path.
pub fn stamp_path(target: &Path, handoff: &Path) -> PathBuf {
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    let resolved_handoff = fsio::resolve(&fsio::expand_user(handoff));
    let identity = sha256_hex(resolved_handoff.to_string_lossy().as_bytes());
    resolved_target
        .join(".brigade")
        .join("handoffs")
        .join("origins")
        .join(format!("{identity}.json"))
}

pub fn key_id(key: &[u8]) -> String {
    sha256_hex(key)[..8].to_string()
}

pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn valid_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_review_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_origin(origin: &Origin) -> bool {
    SESSION_KINDS.contains(&origin.session_kind.as_str())
        && valid_label(&origin.harness)
        && valid_label(&origin.host)
}

fn valid_review(review: &ReviewDraft) -> bool {
    valid_review_code(&review.code)
}

fn current_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        if let Ok(meta) = fs::metadata("/proc/self") {
            return Some(meta.uid());
        }
        static CACHED_UID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
        *CACHED_UID.get_or_init(|| {
            std::process::Command::new("id")
                .arg("-u")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .parse::<u32>()
                        .ok()
                })
        })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Reject any symlinked parent component from `anchor` down to `path.parent()`.
fn has_symlinked_ancestors_under(anchor: &Path, path: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(anchor) else {
        return false;
    };
    let mut cur = anchor.to_path_buf();
    for component in rel.components() {
        cur.push(component);
        if fsio::is_symlink(&cur) {
            return true;
        }
    }
    false
}

/// Read one stable, single-link regular file through a no-follow descriptor.
pub fn read_handoff(
    path: &Path,
    max_bytes: usize,
    private_key: bool,
) -> std::result::Result<Vec<u8>, ReadHandoffError> {
    let info = fs::symlink_metadata(path).map_err(ReadHandoffError::Io)?;
    if info.file_type().is_symlink() {
        return Err(ReadHandoffError::Linked);
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|err| {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return ReadHandoffError::Linked;
        }
        ReadHandoffError::Io(err)
    })?;
    let before = file.metadata().map_err(ReadHandoffError::Io)?;
    if !before.file_type().is_file() {
        return Err(ReadHandoffError::Io(io::Error::other(
            "handoff is not a regular file",
        )));
    }
    #[cfg(unix)]
    {
        if before.nlink() != 1 {
            return Err(ReadHandoffError::Linked);
        }
    }
    if before.len() > max_bytes as u64 {
        return Err(ReadHandoffError::TooLarge(before.len()));
    }
    #[cfg(unix)]
    if private_key {
        let mode = before.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(ReadHandoffError::Io(io::Error::other(
                "origin key is not private to the current user",
            )));
        }
        let Some(uid) = current_uid() else {
            return Err(ReadHandoffError::Io(io::Error::other(
                "cannot determine current user for origin key check",
            )));
        };
        if before.uid() != uid {
            return Err(ReadHandoffError::Io(io::Error::other(
                "origin key is not private to the current user",
            )));
        }
    }
    let mut data = Vec::with_capacity((before.len() as usize).min(max_bytes));
    let mut limited = (&mut file).take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut data)
        .map_err(ReadHandoffError::Io)?;
    let after = file.metadata().map_err(ReadHandoffError::Io)?;
    let now = fs::symlink_metadata(path).map_err(ReadHandoffError::Io)?;
    let changed = {
        #[cfg(unix)]
        {
            before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.mode() != after.mode()
                || before.nlink() != after.nlink()
                || before.uid() != after.uid()
                || before.gid() != after.gid()
                || before.size() != after.size()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
                || before.ctime() != after.ctime()
                || before.ctime_nsec() != after.ctime_nsec()
                || (now.dev(), now.ino()) != (before.dev(), before.ino())
                || !now.file_type().is_file()
        }
        #[cfg(not(unix))]
        {
            before.len() != after.len() || !now.file_type().is_file()
        }
    };
    if changed || data.len() as u64 != before.len() || data.len() > max_bytes {
        return Err(ReadHandoffError::Io(io::Error::other(
            "file changed during origin read",
        )));
    }
    Ok(data)
}

/// Fixed-path workspace authority key. Never honors env overrides or creates a key.
pub fn workspace_key(target: &Path) -> Option<Vec<u8>> {
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    let brigade_dir = resolved_target.join(".brigade");
    if has_symlinked_ancestors_under(&resolved_target, &brigade_dir) {
        return None;
    }
    let key_path = brigade_dir.join(KEY_NAME);
    let data = read_handoff(&key_path, MAX_KEY_BYTES, true).ok()?;
    let text = std::str::from_utf8(&data).ok()?.trim();
    let key = decode_hex(text)?;
    (key.len() == 32).then_some(key)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for chunk in text.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn publication_identity(handoff: &Path) -> io::Result<Vec<i64>> {
    let info = fs::symlink_metadata(handoff)?;
    if !info.file_type().is_file() {
        return Err(io::Error::other("linked handoff publication"));
    }
    #[cfg(unix)]
    {
        if info.nlink() != 1 {
            return Err(io::Error::other("linked handoff publication"));
        }
        let mtime_ns = info
            .mtime()
            .saturating_mul(1_000_000_000)
            .saturating_add(info.mtime_nsec());
        Ok(vec![
            info.dev() as i64,
            info.ino() as i64,
            mtime_ns,
            info.size() as i64,
        ])
    }
    #[cfg(not(unix))]
    {
        Ok(vec![0, 0, 0, info.len() as i64])
    }
}

fn compute_mac(payload: &Map<String, Value>, key: &[u8]) -> String {
    let encoded = pyjson::dumps(&Value::Object(payload.clone()), Style::Compact);
    let mut message = String::with_capacity(SCHEMA.len() + 1 + encoded.len());
    message.push_str(SCHEMA);
    message.push('\n');
    message.push_str(&encoded);
    hmac_sha256_hex(key, message.as_bytes())
}

fn make_dir_0700(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn stamp_internal(
    target: &Path,
    handoff: &Path,
    snapshot: &[u8],
    claims: Map<String, Value>,
) -> io::Result<bool> {
    let Some(key) = workspace_key(target) else {
        return Ok(false);
    };
    let publication = publication_identity(handoff)?;
    let sidecar = stamp_path(target, handoff);
    let path_digest = sidecar
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let handoff_name = handoff
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut payload = Map::new();
    payload.insert("schema".into(), json!(SCHEMA));
    payload.insert("nonce".into(), json!(fsio::random_hex(16)?));
    payload.insert("handoff_name".into(), json!(handoff_name));
    payload.insert("path_digest".into(), json!(path_digest));
    payload.insert("publication".into(), json!(publication));
    payload.insert("sha256".into(), json!(sha256_hex(snapshot)));
    for (k, v) in claims {
        payload.insert(k, v);
    }
    payload.insert("key_id".into(), json!(key_id(&key)));
    let mac = compute_mac(&payload, &key);
    payload.insert("mac".into(), json!(mac));

    let parent = sidecar
        .parent()
        .ok_or_else(|| io::Error::other("invalid sidecar path"))?;
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    if has_symlinked_ancestors_under(&resolved_target, parent) {
        return Err(io::Error::other("origin sidecar directory is a symlink"));
    }
    make_dir_0700(parent)?;
    let text = format!(
        "{}\n",
        pyjson::dumps(&Value::Object(payload), Style::Default)
    );
    let name = sidecar
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::other("invalid sidecar name"))?;
    fsio::publish_file(parent, name, &text, true)?;
    Ok(true)
}

fn verify_internal(
    target: &Path,
    handoff: &Path,
    snapshot: &[u8],
    bind_publication: bool,
) -> Option<(Map<String, Value>, VerifiedStamp)> {
    let key = workspace_key(target)?;
    let sidecar = stamp_path(target, handoff);
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    if has_symlinked_ancestors_under(&resolved_target, sidecar.parent()?) {
        return None;
    }
    let raw = read_handoff(&sidecar, MAX_SIDECAR_BYTES, false).ok()?;
    let mut payload = match serde_json::from_slice::<Value>(&raw).ok()? {
        Value::Object(map) => map,
        _ => return None,
    };
    let mac = match payload.remove("mac") {
        Some(Value::String(s)) if valid_hex64(&s) => s,
        _ => return None,
    };
    let expected_mac = compute_mac(&payload, &key);
    if !constant_time_eq(mac.as_bytes(), expected_mac.as_bytes()) {
        return None;
    }
    let handoff_name = handoff.file_name()?.to_string_lossy();
    let path_digest = sidecar.file_stem()?.to_string_lossy();
    if payload.get("schema").and_then(Value::as_str) != Some(SCHEMA)
        || payload.get("handoff_name").and_then(Value::as_str) != Some(handoff_name.as_ref())
        || payload.get("path_digest").and_then(Value::as_str) != Some(path_digest.as_ref())
        || payload.get("sha256").and_then(Value::as_str) != Some(sha256_hex(snapshot).as_str())
        || payload.get("key_id").and_then(Value::as_str) != Some(key_id(&key).as_str())
    {
        return None;
    }
    if bind_publication {
        let expected_pub = publication_identity(handoff).ok()?;
        let actual_pub: Vec<i64> = payload
            .get("publication")
            .and_then(Value::as_array)?
            .iter()
            .map(Value::as_i64)
            .collect::<Option<Vec<_>>>()?;
        if actual_pub != expected_pub {
            return None;
        }
    }
    let consumed = sidecar
        .parent()?
        .parent()?
        .join("consumed-stamps")
        .join(&mac);
    match fs::symlink_metadata(&consumed) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Some((
            payload,
            VerifiedStamp {
                sidecar,
                consumed,
                unstamped: false,
            },
        )),
        _ => None,
    }
}

/// Publish a MAC-less placeholder sidecar so a draft that cannot be signed waits for review.
pub fn publish_unverified_stamp(target: &Path, handoff: &Path) -> io::Result<()> {
    let sidecar = stamp_path(target, handoff);
    let parent = sidecar
        .parent()
        .ok_or_else(|| io::Error::other("invalid sidecar path"))?;
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    if has_symlinked_ancestors_under(&resolved_target, parent) {
        return Err(io::Error::other("origin sidecar directory is a symlink"));
    }
    make_dir_0700(parent)?;
    let path_digest = sidecar
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let handoff_name = handoff
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let payload = json!({
        "schema": SCHEMA,
        "unstamped": true,
        "handoff_name": handoff_name,
        "path_digest": path_digest,
    });
    let text = format!("{}\n", pyjson::dumps(&payload, Style::Default));
    let name = sidecar
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| io::Error::other("invalid sidecar name"))?;
    fsio::publish_file(parent, name, &text, true)?;
    Ok(())
}

/// Sign an already-published handoff draft. Returns `Ok(false)` if no private workspace key exists.
pub fn stamp_handoff(
    target: &Path,
    handoff: &Path,
    snapshot: &[u8],
    origin: &Origin,
) -> Result<bool> {
    if !valid_origin(origin) {
        return Err(Error::Invalid("invalid handoff origin".into()));
    }
    let mut claims = Map::new();
    claims.insert("origin".into(), origin.to_json());
    Ok(stamp_internal(target, handoff, snapshot, claims)?)
}

/// Verify exactly the bytes ingest parsed. Every unverifiable case returns `None`.
pub fn verify_handoff(target: &Path, handoff: &Path, snapshot: &[u8]) -> Option<VerifiedOrigin> {
    let (payload, stamp) = verify_internal(target, handoff, snapshot, true)?;
    let origin_obj = payload.get("origin")?.as_object()?;
    let session_kind = origin_obj.get("session_kind")?.as_str()?.to_string();
    let untrusted_tools = match origin_obj.get("untrusted_tools") {
        Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        _ => return None,
    };
    let harness = origin_obj.get("harness")?.as_str()?.to_string();
    let host = origin_obj.get("host")?.as_str()?.to_string();
    let origin = Origin {
        session_kind,
        untrusted_tools,
        harness,
        host,
    };
    if !valid_origin(&origin) {
        return None;
    }
    let causal_receipt_digest = payload
        .get("causal_receipt_digest")
        .and_then(Value::as_str)
        .filter(|d| valid_hex64(d))
        .map(str::to_string);
    Some(VerifiedOrigin {
        origin,
        stamp,
        unstamped: false,
        causal_receipt_digest,
    })
}

fn absolute_unresolved(path: &Path) -> PathBuf {
    let expanded = fsio::expand_user(path);
    let joined = if expanded.is_absolute() {
        expanded
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(expanded)
    } else {
        expanded
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }
    normalized
}

/// Read a stamp-less draft in the owner's own inbox as an unknown origin.
pub fn unstamped_origin(
    target: &Path,
    handoff: &Path,
    snapshot: &[u8],
    own_inboxes: &BTreeSet<PathBuf>,
) -> Option<VerifiedOrigin> {
    let unresolved_handoff = absolute_unresolved(handoff);
    let unresolved_parent = unresolved_handoff.parent()?;
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    if fsio::is_symlink(unresolved_parent)
        || has_symlinked_ancestors_under(&resolved_target, unresolved_parent)
    {
        return None;
    }
    if !own_inboxes.contains(unresolved_parent) {
        return None;
    }
    let sidecar = stamp_path(target, handoff);
    match fs::symlink_metadata(&sidecar) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return None,
    }
    let stem = sidecar.file_stem()?.to_string_lossy();
    let digest_input = format!("{UNSTAMPED_CLAIM_SCHEMA}\n{stem}\n{}", sha256_hex(snapshot));
    let digest = sha256_hex(digest_input.as_bytes());
    let consumed = sidecar
        .parent()?
        .parent()?
        .join("consumed-stamps")
        .join(digest);
    Some(VerifiedOrigin {
        origin: Origin {
            session_kind: "unknown".into(),
            untrusted_tools: None,
            harness: "unknown".into(),
            host: "unknown".into(),
        },
        stamp: VerifiedStamp {
            sidecar,
            consumed,
            unstamped: true,
        },
        unstamped: true,
        causal_receipt_digest: None,
    })
}

fn is_review_location(target: &Path, draft: &Path) -> bool {
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    let expected = resolved_target.join("memory").join("handoff-inbox");
    let unresolved_draft = absolute_unresolved(draft);
    let Some(parent) = unresolved_draft.parent() else {
        return false;
    };
    if fsio::is_symlink(parent) || has_symlinked_ancestors_under(&resolved_target, parent) {
        return false;
    }
    parent == expected
}

/// Sign ingest's review routing decision and flags, bound to this publication's bytes.
pub fn stamp_review_draft(
    target: &Path,
    draft: &Path,
    snapshot: &[u8],
    review: &ReviewDraft,
) -> Result<bool> {
    if !valid_review(review) || !is_review_location(target, draft) {
        return Err(Error::Invalid("invalid review draft origin".into()));
    }
    let mut claims = Map::new();
    claims.insert("review".into(), review.to_json());
    Ok(stamp_internal(target, draft, snapshot, claims)?)
}

pub fn verify_review_draft(
    target: &Path,
    draft: &Path,
    snapshot: &[u8],
) -> Option<VerifiedReviewDraft> {
    if !is_review_location(target, draft) {
        return None;
    }
    let (payload, stamp) = verify_internal(target, draft, snapshot, false)?;
    let review_obj = payload.get("review")?.as_object()?;
    let review = ReviewDraft {
        code: review_obj.get("code")?.as_str()?.to_string(),
        promote_cards: review_obj.get("promote_cards")?.as_bool()?,
        route_documents: review_obj.get("route_documents")?.as_bool()?,
    };
    valid_review(&review).then_some(VerifiedReviewDraft { review, stamp })
}

pub fn remove_stamp(sidecar: &Path) {
    let _ = fs::remove_file(sidecar);
}

fn sweep_claim_temporaries(parent: &Path) {
    let temp_dir = parent.join("temporaries");
    let Ok(entries) = fs::read_dir(&temp_dir) else {
        return;
    };
    for entry in entries.flatten().take(64) {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(marker_name) = name
            .strip_prefix(".claim-")
            .and_then(|rest| rest.strip_suffix(".tmp"))
        else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let nlink = meta.nlink();
            if nlink == 2 {
                let Ok(marker_meta) = fs::symlink_metadata(parent.join(marker_name)) else {
                    continue;
                };
                if (marker_meta.dev(), marker_meta.ino()) != (meta.dev(), meta.ino()) {
                    continue;
                }
            } else if nlink != 1 {
                continue;
            }
        }
        let _ = fs::remove_file(&path);
    }
    if let Ok(dir) = fs::File::open(&temp_dir) {
        let _ = dir.sync_all();
    }
}

fn claim_marker(consumed: &Path, decision_id: &str) -> bool {
    let Some(parent) = consumed.parent() else {
        return false;
    };
    let Some(name) = consumed.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if fs::create_dir_all(parent).is_err() {
        return false;
    }
    let Ok(_lock) = fsio::FileLock::acquire(
        &parent.join(".claims.lock"),
        std::time::Duration::from_secs(30),
    ) else {
        return false;
    };
    sweep_claim_temporaries(parent);
    let data = decision_id.as_bytes();
    if let Ok(meta) = fs::symlink_metadata(consumed) {
        if !meta.file_type().is_file() || decision_id.is_empty() {
            return false;
        }
        #[cfg(unix)]
        if meta.nlink() != 1 {
            return false;
        }
        return fs::read(consumed).is_ok_and(|existing| existing == data);
    }
    let temp_dir = parent.join("temporaries");
    if fs::create_dir_all(&temp_dir).is_err() {
        return false;
    }
    let temp_path = temp_dir.join(format!(".claim-{name}.tmp"));
    let _ = fs::remove_file(&temp_path);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let Ok(mut file) = opts.open(&temp_path) else {
        return false;
    };
    let write_ok = file.write_all(data).is_ok() && file.sync_all().is_ok();
    drop(file);
    if !write_ok {
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    let linked = match fs::hard_link(&temp_path, consumed) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            !decision_id.is_empty() && fs::read(consumed).is_ok_and(|existing| existing == data)
        }
        Err(_) => false,
    };
    let _ = fs::remove_file(&temp_path);
    linked
}

pub fn claim_review_stamp(target: &Path, mac: &str, decision_id: &str) -> bool {
    if !valid_hex64(mac) {
        return false;
    }
    let consumed = fsio::resolve(&fsio::expand_user(target))
        .join(".brigade")
        .join("handoffs")
        .join("consumed-stamps")
        .join(mac);
    claim_marker(&consumed, decision_id)
}

pub fn owns_review_claim(target: &Path, mac: &str, decision_id: &str) -> bool {
    if !valid_hex64(mac) || decision_id.is_empty() {
        return false;
    }
    let claims_dir = fsio::resolve(&fsio::expand_user(target))
        .join(".brigade")
        .join("handoffs")
        .join("consumed-stamps");
    let consumed = claims_dir.join(mac);
    let Ok(_lock) = fsio::FileLock::acquire(
        &claims_dir.join(".claims.lock"),
        std::time::Duration::from_secs(30),
    ) else {
        return false;
    };
    sweep_claim_temporaries(&claims_dir);
    let Ok(meta) = fs::symlink_metadata(&consumed) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    if meta.nlink() != 1 {
        return false;
    }
    fs::read(&consumed).is_ok_and(|data| data == decision_id.as_bytes())
}

/// Detect default provenance for `brigade handoff draft`.
pub fn draft_origin() -> Origin {
    let session_kind = if std::env::var("BRIGADE_RUN_ID")
        .ok()
        .is_some_and(|v| !v.is_empty())
    {
        "worker"
    } else {
        "unknown"
    };
    let harness = detect_harness();
    let host = detect_hostname();
    Origin {
        session_kind: session_kind.into(),
        untrusted_tools: None,
        harness: if valid_label(&harness) {
            harness
        } else {
            "unknown".into()
        },
        host: if valid_label(&host) {
            host
        } else {
            "unknown".into()
        },
    }
}

fn detect_harness() -> String {
    if std::env::var("CLAUDECODE").is_ok() || std::env::var("CLAUDE_CODE_ENTRYPOINT").is_ok() {
        "claude".into()
    } else if std::env::var("CODEX_THREAD_ID").is_ok() || std::env::var("CODEX_CI").is_ok() {
        "codex".into()
    } else if std::env::var("OPENCLAW_SESSION_KEY").is_ok() {
        "openclaw".into()
    } else if std::env::var("CURSOR_AGENT").is_ok() {
        "cursor".into()
    } else {
        "unknown".into()
    }
}

fn detect_hostname() -> String {
    if let Ok(name) = fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".into())
}

/// Helper to read `File` without following symlinks when checking for stamp absence.
pub fn sidecar_exists(target: &Path, handoff: &Path) -> bool {
    fs::symlink_metadata(stamp_path(target, handoff)).is_ok()
}

/// Read the workspace's configured writer inbox paths (relative to `target`).
pub fn selection_writer_inbox_rels(target: &Path) -> Result<Vec<String>> {
    let config_path = fsio::resolve(&fsio::expand_user(target))
        .join(".brigade")
        .join("config.json");
    if !config_path.exists() && !fsio::is_symlink(&config_path) {
        return Ok(vec![".claude/memory-handoffs".into()]);
    }
    let raw = fsio::read_bounded(&config_path, fsio::MAX_STATE_BYTES).map_err(|err| match err {
        fsio::ReadError::TooLarge => Error::Invalid("brigade config is too large".into()),
        fsio::ReadError::Io(e) => Error::Invalid(format!("cannot read brigade config: {e}")),
    })?;
    let doc: Value = serde_json::from_slice(&raw)
        .map_err(|e| Error::Invalid(format!("invalid brigade config JSON: {e}")))?;
    let Some(selection) = doc.get("selection") else {
        return Ok(vec![".claude/memory-handoffs".into()]);
    };
    let Some(selection_obj) = selection.as_object() else {
        return Err(Error::Invalid(
            "invalid brigade config: selection must be an object".into(),
        ));
    };
    let Some(harnesses_val) = selection_obj.get("harnesses") else {
        return Ok(vec![".claude/memory-handoffs".into()]);
    };
    let Some(harnesses) = harnesses_val.as_array() else {
        return Err(Error::Invalid(
            "invalid brigade config: selection.harnesses must be a list".into(),
        ));
    };
    let mut names: Vec<&str> = Vec::with_capacity(harnesses.len());
    for item in harnesses {
        let Some(name) = item.as_str() else {
            return Err(Error::Invalid(
                "invalid brigade config: selection.harnesses entries must be strings".into(),
            ));
        };
        names.push(name);
    }
    names.sort_unstable();
    names.dedup();
    let mut out = Vec::new();
    for name in names {
        if let Some((_, rel)) = super::WRITER_INBOXES.iter().find(|(h, _)| *h == name) {
            out.push((*rel).to_string());
        }
    }
    Ok(out)
}

/// The memory owner's own per-harness writer inboxes, never an externally declared root.
pub fn own_inbox_paths(target: &Path) -> BTreeSet<PathBuf> {
    let resolved_target = fsio::resolve(&fsio::expand_user(target));
    let Ok(rels) = selection_writer_inbox_rels(&resolved_target) else {
        return BTreeSet::new();
    };
    rels.into_iter()
        .map(|rel| fsio::resolve(&resolved_target.join(rel)))
        .filter(|path| path.is_dir())
        .collect()
}

/// Keep unused `File` import out of warnings on non-unix.
#[allow(dead_code)]
fn _use_file(_f: &File) {}
