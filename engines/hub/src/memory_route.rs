//! `POST /memory` (S13a, D21): additive under contract v1, native only.
//! Not configured: `/memory` stays an unknown path and the Python upstream
//! answers `404 {"error": "not found"}`. Configured but unable to serve (the
//! store failed to open or migrate, or the family is forced to `proxy`):
//! `503 {"error": "hub busy", "reason": "memory-unavailable"}`.
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::maintenance::Maintenance;
use brigade_hub::memory::{Credential, Reply, Store, worker_grant};
use brigade_hub::writer::{Budget, Command, Writer};
use serde_json::{Value as Json, json};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// Memory bodies are small JSON requests. Card text is capped at 512 KiB.
pub const BODY_LIMIT: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
pub enum MemoryRoute {
    Store(Arc<Store>),
    Unavailable,
}

#[path = "memory_response.rs"]
mod response;
pub fn respond(reply: Reply) -> Response<Body> {
    response::respond(reply.status, reply.body)
}

fn refuse(status: u16, error: &str, code: Option<&str>) -> Response<Body> {
    let mut body = serde_json::json!({ "error": error });
    if let Some(code) = code {
        body["code"] = code.into();
    }
    respond(Reply::new(status, body))
}

/// A body that ended before its declared length, or one past the limit.
pub fn body_refusal(too_large: bool) -> Response<Body> {
    if too_large {
        refuse(
            413,
            "memory request body is too large",
            Some("memory_card_too_large"),
        )
    } else {
        refuse(
            400,
            "incomplete request body",
            Some("memory_request_invalid"),
        )
    }
}
/// A body that did not arrive within the read deadline.
pub fn timeout() -> Response<Body> {
    refuse(408, "request body timeout", Some("memory_request_invalid"))
}

impl MemoryRoute {
    /// Runs before the body is read: availability, method, size and the
    /// credential. The token is hashed inside `authenticate` and never kept.
    #[cfg(test)]
    pub async fn admit(&self, parts: &Parts) -> Result<Credential, Box<Response<Body>>> {
        self.admit_with(parts, None).await
    }
    /// `admit`, for a worker bearer the guard has already resolved.
    pub async fn admit_with(
        &self,
        parts: &Parts,
        worker: Option<Credential>,
    ) -> Result<Credential, Box<Response<Body>>> {
        let fail = |r: Response<Body>| Err(Box::new(r));
        let MemoryRoute::Store(store) = self else {
            return fail(crate::busy("memory-unavailable"));
        };
        if parts.method != "POST" {
            let mut refusal = refuse(
                405,
                "memory accepts POST only",
                Some("memory_method_invalid"),
            );
            // RFC 9110 section 15.5.6: a 405 names the allowed methods.
            refusal
                .headers_mut()
                .insert("allow", axum::http::HeaderValue::from_static("POST"));
            return fail(refusal);
        }
        if parts.headers.contains_key("transfer-encoding") {
            return fail(refuse(
                411,
                "Content-Length is required",
                Some("memory_request_invalid"),
            ));
        }
        if parts.headers.get_all("content-length").iter().count() > 1 {
            return fail(refuse(
                400,
                "bad Content-Length or Transfer-Encoding",
                Some("memory_request_invalid"),
            ));
        }
        let length = parts
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        match length {
            None => {
                return fail(refuse(
                    411,
                    "Content-Length is required",
                    Some("memory_request_invalid"),
                ));
            }
            Some(n) if n > BODY_LIMIT => {
                return fail(refuse(
                    413,
                    "memory request body is too large",
                    Some("memory_card_too_large"),
                ));
            }
            _ => {}
        }
        if let Some(worker) = worker {
            return Ok(worker);
        }
        let token = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|t| !t.is_empty());
        let Some(token) = token else {
            return fail(refuse(401, "unauthorized", None));
        };
        match store.authenticate(token).await {
            Ok(credential) => Ok(credential),
            Err(reply) => fail(respond(reply)),
        }
    }
    pub async fn handle(&self, credential: &Credential, body: &[u8]) -> Response<Body> {
        match self {
            MemoryRoute::Store(store) => respond(store.handle(credential, body).await),
            MemoryRoute::Unavailable => crate::busy("memory-unavailable"),
        }
    }
}

/// `--worker-grants`. `off` is the kill switch: no grant is admitted, issued
/// or honored. `shadow` admits and ends grants for telemetry but mints no
/// bearer and serves no read. `enforce` serves live grants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum WorkerMode {
    #[default]
    Off,
    Shadow,
    Enforce,
}

/// How long a grant change may wait for the hub writer.
const GRANT_DEADLINE: Duration = Duration::from_secs(10);

/// Worker memory grants (#2615). It owns the hub writer and the schema
/// refresh, so the memory store never names either (D23).
pub struct WorkerGrants {
    pub mode: WorkerMode,
    store: Arc<Store>,
    writer: Option<Writer>,
    maintenance: Option<Arc<Maintenance>>,
    ensured: tokio::sync::OnceCell<()>,
    pub metrics: Arc<worker_grant::Metrics>,
}
impl WorkerGrants {
    pub fn new(
        mode: WorkerMode,
        store: Arc<Store>,
        writer: Option<Writer>,
        maintenance: Option<Arc<Maintenance>>,
    ) -> Self {
        Self {
            mode,
            store,
            writer,
            maintenance,
            ensured: tokio::sync::OnceCell::new(),
            metrics: Arc::default(),
        }
    }
    /// The bounded expiry and purge command, or None when grants are off.
    pub fn sweep(&self) -> Option<Box<dyn brigade_hub::maintenance::WriterCommands>> {
        let writer = self
            .writer
            .as_ref()
            .filter(|_| self.mode != WorkerMode::Off)?;
        let (clock, metrics) = (self.store.clock().clone(), self.metrics.clone());
        Some(Box::new(writer.sweeps(move |sweep| {
            (sweep == brigade_hub::maintenance::Sweep::WorkerGrants).then(|| {
                Box::new(worker_grant::Sweep::new(clock.clone(), metrics.clone()))
                    as Box<dyn Command>
            })
        })))
    }
    fn log(&self, op: &str, grant: &Json, reason: &str) {
        let now_ms = self.store.clock().now_ms();
        eprintln!("{}", worker_grant::audit(op, grant, reason, now_ms));
    }
    /// Refuses a worker token no read can use, before any other route sees it.
    pub fn refuse(&self, reason: &str) -> Response<Body> {
        self.metrics.event("refused", 1);
        self.log("refused", &Json::Null, reason);
        respond(worker_grant::refused())
    }
    /// Resolves a worker bearer to its live grant.
    pub async fn authenticate(&self, token: &str) -> Result<Credential, Box<Response<Body>>> {
        self.store
            .authenticate_worker(token)
            .await
            .map_err(|reply| {
                if reply.status == 403 {
                    Box::new(self.refuse("not_live"))
                } else {
                    Box::new(respond(reply))
                }
            })
    }
    async fn read(&self, credential: &Credential, body: &[u8]) -> Reply {
        let served = self.store.worker_read(credential, body).await;
        self.metrics.read(&served.action, served.outcome);
        if served.outcome != "ok" {
            if let Credential::Worker { grant_id, .. } = credential {
                self.log(
                    served.outcome,
                    &json!({"grant_id": grant_id}),
                    served.reason,
                );
            }
        }
        served.reply
    }
    /// None: not a worker credential or a grant action, so the store answers.
    pub async fn handle(self: &Arc<Self>, credential: &Credential, body: &[u8]) -> Option<Reply> {
        if matches!(credential, Credential::Worker { .. }) {
            return Some(self.read(credential, body).await);
        }
        let name = b"worker_grant_";
        if !body.windows(name.len()).any(|w| w == name) {
            return None;
        }
        let raw: Json = serde_json::from_slice(body).ok()?;
        let map = raw.as_object()?.clone();
        let action = map
            .get("action")
            .and_then(Json::as_str)
            .filter(|a| a.starts_with("worker_grant_"))?
            .to_string();
        // Runs to its end even if the caller hangs up: a created table must
        // reach the schema gate, and every change its audit line.
        let (this, credential) = (self.clone(), credential.clone());
        Some(
            tokio::spawn(async move { this.change(&credential, &action, &map).await })
                .await
                .unwrap_or_else(|_| worker_grant::unavailable("worker-grant-failed")),
        )
    }
    async fn change(
        &self,
        credential: &Credential,
        action: &str,
        map: &serde_json::Map<String, Json>,
    ) -> Reply {
        let node = matches!(credential, Credential::Node { .. });
        let result = match action {
            _ if !node && *credential != Credential::Admin => Err(worker_grant::refused()),
            "worker_grant_admit" | "worker_grant_issue" if !node => Err(worker_grant::refused()),
            "worker_grant_admit" if self.mode == WorkerMode::Off => Err(worker_grant::refused()),
            "worker_grant_issue" if self.mode != WorkerMode::Enforce => {
                Err(worker_grant::refused())
            }
            "worker_grant_admit" => self.admit(credential, map).await,
            "worker_grant_issue" => self.issue(credential, map).await,
            "worker_grant_revoke" => self.revoke(credential, map).await,
            "worker_grant_status" => match worker_grant::parse_status(map, credential) {
                Ok(selector) => return self.store.worker_status(credential, selector).await,
                Err(reply) => Err(reply),
            },
            _ => Err(Reply::new(
                400,
                json!({"error": "unknown worker grant action", "code": "memory_request_invalid"}),
            )),
        };
        let answer = match result {
            Ok(answer) => answer,
            Err(reply) => {
                if matches!(reply.status, 401 | 403) {
                    self.metrics.event("refused", 1);
                    let reason = reply.body["reason"].as_str().unwrap_or(action);
                    self.log("refused", &Json::Null, reason);
                }
                return reply;
            }
        };
        let reply = Reply::new(
            answer["status"].as_u64().unwrap_or(500) as u16,
            answer["body"].clone(),
        );
        let event = answer["event"].as_str().unwrap_or("");
        self.metrics
            .event(event, answer["count"].as_u64().unwrap_or(1));
        if reply.body["reason"] == "grant_cap" {
            self.metrics.cap();
        }
        let reason = ["reason", "ended_reason", "code"]
            .iter()
            .find_map(|k| reply.body[*k].as_str())
            .unwrap_or("");
        self.log(event, &answer["grant"], reason);
        reply
    }
    fn writer(&self) -> Result<&Writer, Reply> {
        self.writer.as_ref().ok_or_else(|| {
            Reply::new(
                503,
                json!({"error": "worker grants need the hub writer", "code": "memory_action_unavailable"}),
            )
        })
    }
    async fn submit(&self, command: impl Command) -> Result<Json, Reply> {
        let budget = Budget {
            events: 1,
            bytes: 16 * 1024,
            durable: true,
            deadline: Instant::now() + GRANT_DEADLINE,
        };
        let failed = |f: brigade_hub::writer::Failure| {
            let mut reply = worker_grant::unavailable(f.reason);
            reply.status = f.status;
            reply
        };
        match self.writer()?.submit(command, budget).await {
            Ok(answer) => match answer.await {
                Ok(answer) => answer.map_err(failed),
                Err(_) => Err(worker_grant::unavailable("writer-stopped")),
            },
            Err(f) => Err(failed(f)),
        }
    }
    /// Creates the lazy table on the first admission, then moves the schema
    /// gate past it so the change does not close hub writes. Concurrent first
    /// admissions wait here, and a failed refresh leaves the next to retry it.
    async fn ensure(&self) -> Result<(), Reply> {
        self.ensured
            .get_or_try_init(|| async {
                self.submit(brigade_hub::schema::lazy::EnsureCommand {
                    family: worker_grant::FAMILY,
                })
                .await?;
                if let Some(maintenance) = &self.maintenance {
                    maintenance
                        .refresh_schema()
                        .await
                        .map_err(|_| worker_grant::unavailable("schema-changed"))?;
                }
                Ok(())
            })
            .await
            .copied()
    }
    async fn admit(
        &self,
        credential: &Credential,
        map: &serde_json::Map<String, Json>,
    ) -> Result<Json, Reply> {
        let request = worker_grant::Admission::parse(map)?;
        self.writer()?;
        if let Some(refusal) = self.store.worker_node_refusal(credential).await {
            return Err(refusal);
        }
        self.store
            .worker_delegated(credential.principal(), &request.repo)
            .await?;
        self.ensure().await?;
        let now_ms = self.store.clock().now_ms();
        self.submit(worker_grant::Admit {
            credential: credential.clone(),
            admin: self.store.admin_digest().into(),
            grant_id: format!("wmg-{}", brigade_hub::memory::ids::mint(now_ms)),
            request,
            fence: self.store.worker_fence(),
            now_ms,
        })
        .await
    }
    async fn issue(
        &self,
        credential: &Credential,
        map: &serde_json::Map<String, Json>,
    ) -> Result<Json, Reply> {
        let grant_id = worker_grant::parse_issue(map)?;
        self.writer()?;
        if let Some(refusal) = self.store.worker_node_refusal(credential).await {
            return Err(refusal);
        }
        let fenced = self
            .store
            .worker_fenced(&grant_id, credential.principal())
            .await?;
        let (bearer, digest) =
            worker_grant::mint_bearer().map_err(|_| worker_grant::unavailable("random-source"))?;
        let mut answer = self
            .submit(worker_grant::Issue {
                credential: credential.clone(),
                admin: self.store.admin_digest().into(),
                grant_id,
                digest,
                fenced,
                now_ms: self.store.clock().now_ms(),
            })
            .await?;
        if answer["event"] == "issued" {
            answer["body"]["bearer"] = bearer.into();
        }
        Ok(answer)
    }
    async fn revoke(
        &self,
        credential: &Credential,
        map: &serde_json::Map<String, Json>,
    ) -> Result<Json, Reply> {
        let (selector, reason) = worker_grant::parse_revoke(map, credential)?;
        self.submit(worker_grant::Revoke {
            credential: credential.clone(),
            admin: self.store.admin_digest().into(),
            selector,
            reason,
            now_ms: self.store.clock().now_ms(),
        })
        .await
    }
}
