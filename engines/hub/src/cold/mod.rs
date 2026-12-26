//! Native handlers for the `cold` API route family (opt-in via
//! `--route-mode cold=native`; `cold` stays `proxy` by default).
//!
//! Unported cold routes return `None` from `ColdRoute` and fall through to the
//! Python upstream unchanged.
pub mod audit;
pub mod enrollment;
pub mod findings;
pub mod identity;
pub mod master_roster;
pub mod preference;

use crate::wire;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// An HTTP status and Python-exact JSON response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColdReply {
    pub status: u16,
    pub body: String,
}

impl ColdReply {
    pub fn new(status: u16, body: String) -> Self {
        Self { status, body }
    }

    pub fn error(status: u16, message: &str) -> Self {
        Self {
            status,
            body: wire::object(&[("error", wire::quote(message))]),
        }
    }
}

/// Constant-time equality for equal-length byte slices (e.g. hex digests or tokens).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Hex-encode bytes as lowercase ASCII.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Lowercase SHA-256 hex digest of UTF-8 text.
pub fn sha256_hex(input: &[u8]) -> String {
    hex_encode(&Sha256::digest(input))
}

/// RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Parse a URL query string matching Python's `urllib.parse.parse_qs(..., keep_blank_values=True)`.
pub fn parse_qs_keep_blank(query: &str) -> Vec<(String, Vec<String>)> {
    let mut ordered: Vec<(String, Vec<String>)> = Vec::new();
    if query.is_empty() {
        return ordered;
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let key = percent_decode_lossy(raw_k);
        let val = percent_decode_lossy(raw_v);
        if let Some((_, values)) = ordered.iter_mut().find(|(k, _)| k == &key) {
            values.push(val);
        } else {
            ordered.push((key, vec![val]));
        }
    }
    ordered
}

fn percent_decode_lossy(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Check whether `GET /cloud` requests the fixed-size capabilities preflight.
pub fn is_cloud_capabilities(query: Option<&str>) -> bool {
    let Some(q) = query else {
        return false;
    };
    parse_qs_keep_blank(q)
        .into_iter()
        .find(|(k, _)| k == "view")
        .and_then(|(_, values)| values.into_iter().next())
        .is_some_and(|v| v == "capabilities")
}

/// Fixed-size response for `GET /cloud?view=capabilities`.
pub fn cloud_capabilities_reply() -> ColdReply {
    ColdReply::new(
        200,
        wire::object(&[("schema", wire::quote("brigade.fleet_cloud.v1"))]),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case_1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hex_encode(&hmac_sha256(&key, data)),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn cloud_capabilities_query_matches_python() {
        assert!(is_cloud_capabilities(Some("view=capabilities")));
        assert!(is_cloud_capabilities(Some("all=1&view=capabilities")));
        assert!(!is_cloud_capabilities(Some("view=other")));
        assert!(!is_cloud_capabilities(None));
        assert_eq!(
            cloud_capabilities_reply().body,
            r#"{"schema": "brigade.fleet_cloud.v1"}"#
        );
    }
}
