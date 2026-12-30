//! Cloud lease admission, binding, renewal, release and observation on
//! `POST /cloud` and `GET /cloud`.
//!
//! Ports the cloud-lease protocol of `brigade.fleet_client_cloud` so Rust
//! `run cloud launch` and `run cloud sync` enforce the same hub admission and
//! lease-lifecycle invariants as Python.
use crate::{
    client::{Credential, FleetClient, JsonObject, http_error, object},
    error::{FleetError, Result},
    node,
    transport::{HubRequest, join},
};
use hyper::Method;
use serde_json::{Map, Value, json};
use std::time::Duration;

/// Cloud admission fences provider work, so its transport uses the same hard
/// deadline as claims. A missing or unavailable hub is a refusal, never a
/// reason to start provider work locally.
pub const CLOUD_TIMEOUT: Duration = Duration::from_millis(2500);
/// Short admission TTL covering the submit round trip before `bind_cloud`.
pub const CLOUD_ADMIT_TTL_SECONDS: u64 = 300;
/// Six-hour TTL once bound to a live provider session, matching Python
/// `CLOUD_BOUND_TTL_SECONDS`.
pub const CLOUD_BOUND_TTL_SECONDS: u64 = 6 * 60 * 60;
/// Hard byte cap for `/cloud` responses (`MAX_CLOUD_RESPONSE_BYTES`).
pub const MAX_CLOUD_RESPONSE_BYTES: usize = 64 * 1024;

const CLOUD_LEASE_FIELDS: &[&str] = &[
    "lease_id",
    "provider",
    "provider_task_id",
    "repo",
    "label",
    "owner_node",
    "owner_conductor",
    "state",
    "admitted_at",
    "renewed_at",
    "ttl_seconds",
    "expires_at",
    "artifact_ref",
    "released_at",
    "expired",
];

/// Outcome of one cloud-lease operation (`admit`, `bind`, `renew`, `release`).
///
/// `holder` is returned only to the local caller that supplied or minted it.
/// The hub never returns holder tokens, and `lease` is restricted to the
/// public lease fields before leaving the transport layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudDecision {
    pub granted: bool,
    pub reason: String,
    pub lease: Option<JsonObject>,
    pub detail: Option<String>,
    pub holder: Option<String>,
}

impl CloudDecision {
    fn refused(reason: impl Into<String>, holder: String) -> Self {
        Self {
            granted: false,
            reason: reason.into(),
            lease: None,
            detail: None,
            holder: Some(holder),
        }
    }
}

/// Parameters for `FleetClient::admit_cloud`.
#[derive(Clone, Debug, Default)]
pub struct CloudAdmitRequest<'a> {
    pub provider: &'a str,
    pub repo: Option<&'a str>,
    pub label: Option<&'a str>,
    pub prompt_hash: Option<&'a str>,
    pub conductor: Option<&'a str>,
    pub ttl_seconds: u64,
    pub lease_id: Option<&'a str>,
    pub holder: Option<&'a str>,
}

/// Sanitized `GET /cloud` snapshot, never containing holder capabilities.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloudSnapshot {
    pub leases: Vec<JsonObject>,
    pub policy: JsonObject,
}

fn safe_cloud_lease(raw: Option<&Value>) -> Option<JsonObject> {
    let map = raw?.as_object()?;
    let mut safe = Map::new();
    for (k, v) in map {
        if CLOUD_LEASE_FIELDS.contains(&k.as_str()) {
            safe.insert(k.clone(), v.clone());
        }
    }
    Some(safe)
}

fn normalize_cloud_prompt_hash(value: Option<&str>) -> Option<String> {
    let stripped = value?.trim();
    if stripped.is_empty() {
        return None;
    }
    Some(
        stripped
            .strip_prefix("sha256:")
            .unwrap_or(stripped)
            .to_string(),
    )
}

fn ok_key_for(action: &str) -> &'static str {
    match action {
        "admit" => "admitted",
        "bind" => "bound",
        "renew" => "renewed",
        "release" => "released",
        _ => "ok",
    }
}

fn mint_hex_id() -> String {
    node::new_token_hex().unwrap_or_else(|_| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{nanos:032x}")
    })
}

impl FleetClient {
    async fn cloud_op(
        &self,
        action: &str,
        provider: Option<&str>,
        lease_id: Option<&str>,
        holder: Option<&str>,
        extra: JsonObject,
    ) -> CloudDecision {
        let lease = lease_id
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(mint_hex_id);
        let fence = holder
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(mint_hex_id);

        if self.relative_home {
            return CloudDecision::refused("relative-brigade-home", fence);
        }
        if self.settings.hub_url.is_empty() {
            return CloudDecision::refused("no-hub", fence);
        }
        if !node::node_id_is_claimable(&self.node_id) {
            return CloudDecision {
                granted: false,
                reason: "no-identity".into(),
                lease: None,
                detail: Some(self.node_id.clone()),
                holder: Some(fence),
            };
        }

        let mut body = Map::new();
        body.insert("action".into(), json!(action));
        body.insert("lease_id".into(), json!(lease));
        body.insert("node_id".into(), json!(self.node_id));
        body.insert("holder".into(), json!(fence));
        if let Some(p) = provider {
            body.insert("provider".into(), json!(p));
        }
        for (k, v) in extra {
            body.insert(k, v);
        }

        let url = join(&self.settings.hub_url, "/cloud");
        let token = self.settings.token();
        let req = match HubRequest::post(url, token, CLOUD_TIMEOUT).json(&body) {
            Ok(mut r) => {
                r.limit = MAX_CLOUD_RESPONSE_BYTES;
                r
            }
            Err(_) => return CloudDecision::refused("hub-unavailable", fence),
        };
        let response = match self.send(req).await {
            Ok(r) => r,
            Err(_) => return CloudDecision::refused("hub-unavailable", fence),
        };
        if matches!(response.status, 401 | 403) {
            return CloudDecision::refused("auth-failed", fence);
        }
        let payload = response
            .json()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let safe_lease = safe_cloud_lease(payload.get("lease"));
        let ok_key = ok_key_for(action);
        if response.status == 200 && payload.get(ok_key).and_then(Value::as_bool) == Some(true) {
            let mut merged = safe_lease.unwrap_or_default();
            merged.insert("lease_id".into(), json!(lease));
            return CloudDecision {
                granted: true,
                reason: "ok".into(),
                lease: Some(merged),
                detail: None,
                holder: Some(fence),
            };
        }
        if matches!(response.status, 200 | 409) {
            return CloudDecision {
                granted: false,
                reason: "refused".into(),
                lease: safe_lease,
                detail: None,
                holder: Some(fence),
            };
        }
        CloudDecision::refused("hub-unavailable", fence)
    }

    /// Request cloud admission (`POST /cloud` with `action: "admit"`).
    pub async fn admit_cloud(&self, req: CloudAdmitRequest<'_>) -> CloudDecision {
        let ttl = if req.ttl_seconds == 0 {
            CLOUD_ADMIT_TTL_SECONDS
        } else {
            req.ttl_seconds
        };
        let mut extra = Map::new();
        extra.insert("repo".into(), json!(req.repo));
        extra.insert("label".into(), json!(req.label));
        extra.insert(
            "prompt_hash".into(),
            json!(normalize_cloud_prompt_hash(req.prompt_hash)),
        );
        extra.insert("conductor".into(), json!(req.conductor));
        extra.insert("ttl_seconds".into(), json!(ttl));
        self.cloud_op("admit", Some(req.provider), req.lease_id, req.holder, extra)
            .await
    }

    /// Bind an admitted cloud lease to a live provider task (`action: "bind"`).
    pub async fn bind_cloud(
        &self,
        lease_id: &str,
        provider_task_id: &str,
        artifact_ref: Option<&str>,
        holder: Option<&str>,
        ttl_seconds: Option<u64>,
    ) -> CloudDecision {
        let mut extra = Map::new();
        extra.insert("provider_task_id".into(), json!(provider_task_id));
        extra.insert("artifact_ref".into(), json!(artifact_ref));
        if let Some(ttl) = ttl_seconds {
            extra.insert("ttl_seconds".into(), json!(ttl));
        }
        self.cloud_op("bind", None, Some(lease_id), holder, extra)
            .await
    }

    /// Renew a bound cloud lease (`action: "renew"`).
    pub async fn renew_cloud(
        &self,
        lease_id: &str,
        holder: Option<&str>,
        ttl_seconds: u64,
    ) -> CloudDecision {
        let mut extra = Map::new();
        extra.insert("ttl_seconds".into(), json!(ttl_seconds));
        self.cloud_op("renew", None, Some(lease_id), holder, extra)
            .await
    }

    /// Release a cloud lease (`action: "release"`).
    pub async fn release_cloud(
        &self,
        lease_id: &str,
        state: &str,
        holder: Option<&str>,
    ) -> CloudDecision {
        let mut extra = Map::new();
        extra.insert("state".into(), json!(state));
        self.cloud_op("release", None, Some(lease_id), holder, extra)
            .await
    }

    /// Read the sanitized cloud lease snapshot (`GET /cloud` or `GET /cloud?all=1`).
    pub async fn fetch_cloud(&self, include_all: bool) -> Result<CloudSnapshot> {
        let hub = self.hub()?;
        let token = self.credential(Credential::NodeOrAdmin)?;
        let path = if include_all {
            "/cloud?all=1"
        } else {
            "/cloud"
        };
        let mut req = HubRequest::new(Method::GET, join(hub, path), token, CLOUD_TIMEOUT);
        req.limit = MAX_CLOUD_RESPONSE_BYTES;
        let response = self.send(req).await?;
        if response.status != 200 {
            return Err(http_error(&response));
        }
        let payload = object(&response, "cloud")?;
        let leases = payload
            .get("leases")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| safe_cloud_lease(Some(item)))
                    .collect()
            })
            .unwrap_or_default();
        let policy = payload
            .get("policy")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        Ok(CloudSnapshot { leases, policy })
    }
}

impl FleetError {
    /// True when the error represents an unconfigured hub (no `hub_url`).
    pub fn is_no_hub(&self) -> bool {
        matches!(self, Self::Config(msg) if msg.contains("no fleet hub configured"))
    }
}
