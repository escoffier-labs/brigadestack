//! Native route seam for the `cold` API family (opt-in via `--route-mode cold=native`).
//!
//! Default mode remains `proxy`. When enabled, ported API-only cold routes run
//! natively on the shared lookup, reader, and writer pools; unported cold routes
//! return `None` and fall through to the Python upstream.
use crate::registration::{Reply, digest, quote};
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::{
    claims::{self, ReadConnection},
    cold::{
        self, ColdReply, audit, enrollment, events, findings, identity, master_roster, preference,
    },
    messages,
    policy::{PyValue, parse_json},
    read::ReaderPool,
    writer::{self, Budget},
};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct Cold {
    pub readers: Arc<ReaderPool>,
    pub lookups: Arc<ReaderPool>,
    pub writer: Option<writer::Writer>,
    pub admin: String,
    pub clock: Option<String>,
    pub allow_admin_writes: bool,
    pub events: bool,
    pub storage_policy: messages::Policy,
}

pub enum ColdCaller {
    Public,
    Admin,
    Node {
        id: String,
        bearer_digest: String,
    },
    Findings {
        admin: bool,
        caller: String,
        bearer_digest: Option<String>,
    },
    Messages {
        caller: Option<String>,
    },
}

fn bearer_raw(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
}

fn bearer_digest(parts: &Parts) -> Option<String> {
    bearer_raw(parts).map(digest)
}

fn reply_response(reply: ColdReply) -> Response<Body> {
    Reply {
        status: reply.status,
        body: reply.body,
    }
    .response()
}

fn writer_failure(error: writer::Failure) -> Response<Body> {
    Reply::new(
        error.status,
        &[
            ("error", quote("hub busy")),
            ("reason", quote(error.reason)),
        ],
    )
    .response()
}

fn reader_timeout() -> Response<Body> {
    Reply::new(
        503,
        &[
            ("error", quote("hub busy")),
            ("reason", quote("reader-timeout")),
        ],
    )
    .response()
}

async fn submit_command_or_python<C: writer::Command + 'static>(
    writer: &writer::Writer,
    cmd: C,
    body_len: usize,
) -> Option<Response<Body>> {
    let submitted = writer
        .submit(
            cmd,
            Budget {
                events: 1,
                bytes: body_len.max(1),
                durable: true,
                deadline: Instant::now() + Duration::from_secs(10),
            },
        )
        .await;
    let rx = match submitted {
        Ok(rx) => rx,
        Err(err) => return Some(writer_failure(err)),
    };
    match rx.await {
        Ok(Ok(val)) => {
            if val.get("fallback_python").and_then(|v| v.as_bool()) == Some(true) {
                return None;
            }
            let status = val["status"].as_u64().unwrap_or(500) as u16;
            let body = val["body"].as_str().unwrap_or("{}").to_owned();
            Some(Reply { status, body }.response())
        }
        Ok(Err(err)) => Some(writer_failure(err)),
        Err(_) => Some(
            Reply::new(
                503,
                &[
                    ("error", quote("hub busy")),
                    ("reason", quote("writer-closed")),
                ],
            )
            .response(),
        ),
    }
}

async fn submit_command<C: writer::Command + 'static>(
    writer: &writer::Writer,
    cmd: C,
    body_len: usize,
) -> Response<Body> {
    submit_command_or_python(writer, cmd, body_len)
        .await
        .unwrap_or_else(|| reply_response(ColdReply::error(500, "hub database error")))
}

fn dashboard_plain_error(status: u16) -> Box<Response<Body>> {
    let mut nonce_raw = [0u8; 16];
    let nonce = if brigade_hub::platform::random_bytes(&mut nonce_raw).is_ok() {
        cold::hex_encode(&nonce_raw)
    } else {
        "0".repeat(32)
    };
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; script-src-attr 'none'; \
         style-src 'nonce-{nonce}'; img-src 'self'; manifest-src 'self'; connect-src 'none'; \
         base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    );
    let resp = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("content-security-policy", csp)
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("cache-control", "no-store")
        .header("vary", "Cookie")
        .body(Body::from("Dashboard request refused.\n"))
        .unwrap();
    Box::new(resp)
}

enum ParsedContentLength {
    Value(i64),
    PositiveOverflow,
    NegativeOverflow,
    Invalid,
}

fn parse_content_length(raw: &str) -> ParsedContentLength {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return ParsedContentLength::Invalid;
    }
    let (neg, digits) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return ParsedContentLength::Invalid;
    }
    match trimmed.parse::<i64>() {
        Ok(v) => ParsedContentLength::Value(v),
        Err(_) if neg => ParsedContentLength::NegativeOverflow,
        Err(_) => ParsedContentLength::PositiveOverflow,
    }
}

fn check_api_json_headers(parts: &Parts, limit: usize) -> Result<(), (u16, String)> {
    let has_te = parts
        .headers
        .get_all("transfer-encoding")
        .iter()
        .next()
        .is_some();
    let lengths: Vec<_> = parts.headers.get_all("content-length").iter().collect();
    if has_te || lengths.len() != 1 {
        return Err((400, "bad Content-Length or Transfer-Encoding".into()));
    }
    let raw_len = lengths[0].to_str().unwrap_or("");
    match parse_content_length(raw_len) {
        ParsedContentLength::Value(length) => {
            if length > limit as i64 {
                Err((413, format!("request body exceeds {limit} bytes")))
            } else if length <= 0 {
                Err((400, "missing body".into()))
            } else {
                Ok(())
            }
        }
        ParsedContentLength::PositiveOverflow => {
            Err((413, format!("request body exceeds {limit} bytes")))
        }
        ParsedContentLength::NegativeOverflow => Err((400, "missing body".into())),
        ParsedContentLength::Invalid => Err((400, "bad Content-Length".into())),
    }
}

fn check_dashboard_post_headers(parts: &Parts) -> Result<(), Box<Response<Body>>> {
    if parts
        .headers
        .get_all("transfer-encoding")
        .iter()
        .next()
        .is_some()
    {
        return Err(dashboard_plain_error(400));
    }
    let lengths: Vec<_> = parts.headers.get_all("content-length").iter().collect();
    if lengths.len() != 1 {
        return Err(dashboard_plain_error(400));
    }
    let types: Vec<_> = parts.headers.get_all("content-type").iter().collect();
    let type_ok = types.len() == 1
        && types[0].to_str().ok().is_some_and(|t| {
            t.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        });
    if !type_ok {
        return Err(dashboard_plain_error(415));
    }
    let len_str = lengths[0].to_str().unwrap_or("");
    match parse_content_length(len_str) {
        ParsedContentLength::Value(length) => {
            if length > enrollment::BODY_LIMIT as i64 {
                return Err(dashboard_plain_error(413));
            }
            if length <= 0 {
                return Err(dashboard_plain_error(400));
            }
        }
        ParsedContentLength::PositiveOverflow => return Err(dashboard_plain_error(413)),
        ParsedContentLength::NegativeOverflow | ParsedContentLength::Invalid => {
            return Err(dashboard_plain_error(400));
        }
    }
    Ok(())
}

impl Cold {
    pub fn route(method: &str, path: &str, query: Option<&str>) -> bool {
        match (method, path) {
            ("GET", "/audit")
            | ("GET", "/mesh/identity")
            | ("POST", "/mesh/identity")
            | ("POST", "/mesh/statements")
            | ("GET", "/preference")
            | ("PUT", "/preference")
            | ("GET", "/master-roster")
            | ("POST", "/master-roster")
            | ("GET", "/dashboard/sessions")
            | ("POST", "/dashboard/enrollment")
            | ("POST", "/dashboard/sessions")
            | ("POST", "/findings")
            | ("POST", "/messages") => true,
            ("GET", "/cloud") => cold::is_cloud_capabilities(query),
            _ => false,
        }
    }

    pub async fn auth(&self, parts: &Parts) -> Result<ColdCaller, Box<Response<Body>>> {
        let method = parts.method.as_str();
        let path = parts.uri.path();
        if method == "GET" && path == "/mesh/identity" {
            return Ok(ColdCaller::Public);
        }
        if method == "GET" && path == "/audit" {
            let Some(presented) = bearer_digest(parts) else {
                return Err(Box::new(reply_response(ColdReply::error(
                    401,
                    "admin token required",
                ))));
            };
            if !cold::ct_eq(presented.as_bytes(), self.admin.as_bytes()) {
                return Err(Box::new(reply_response(ColdReply::error(
                    403,
                    "admin token required",
                ))));
            }
            return Ok(ColdCaller::Admin);
        }
        if matches!(
            (method, path),
            ("GET", "/dashboard/sessions")
                | ("POST", "/dashboard/enrollment")
                | ("POST", "/dashboard/sessions")
        ) {
            let Some(presented) = bearer_digest(parts) else {
                return Err(Box::new(reply_response(ColdReply::error(
                    401,
                    "unauthorized",
                ))));
            };
            if !cold::ct_eq(presented.as_bytes(), self.admin.as_bytes()) {
                return Err(Box::new(reply_response(ColdReply::error(
                    403,
                    "unauthorized",
                ))));
            }
            if method == "POST" {
                if !parts.uri.query().unwrap_or("").is_empty() {
                    return Err(Box::new(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    ))));
                }
                check_dashboard_post_headers(parts)?;
            }
            return Ok(ColdCaller::Admin);
        }
        if method == "POST" && path == "/findings" {
            let token = bearer_raw(parts).map(str::to_owned);
            let admin = self.admin.clone();
            let res = self
                .lookups
                .submit(move |c| Ok(findings::authenticate_lookup(c, token.as_deref(), &admin)))
                .await;
            return match res {
                Ok(Ok((is_admin, caller, digest))) => {
                    if let Err((status, msg)) = check_api_json_headers(parts, findings::BODY_LIMIT)
                    {
                        return Err(Box::new(reply_response(
                            findings::FindingError::new(msg, "finding_invalid", status).to_reply(),
                        )));
                    }
                    Ok(ColdCaller::Findings {
                        admin: is_admin,
                        caller,
                        bearer_digest: digest,
                    })
                }
                Ok(Err(err)) => Err(Box::new(reply_response(err.to_reply()))),
                Err(_) => Err(Box::new(crate::busy("credential-lookup"))),
            };
        }

        if method == "POST" && path == "/messages" {
            let Some(key) = bearer_digest(parts) else {
                return Err(Box::new(reply_response(ColdReply::error(
                    401,
                    "unauthorized",
                ))));
            };
            let (admin, allow) = (self.admin.clone(), self.allow_admin_writes);
            return match self
                .lookups
                .submit(move |c| messages::authenticate(&ReadConnection(c), &key, &admin, allow))
                .await
            {
                Ok(Ok(caller)) => Ok(ColdCaller::Messages { caller }),
                Ok(Err((status, body))) => Err(Box::new(Reply { status, body }.response())),
                Err(_) => Err(Box::new(crate::busy("credential-lookup"))),
            };
        }

        // Remaining routes: GET /preference, PUT /preference, GET /master-roster,
        // POST /master-roster, POST /mesh/identity, POST /mesh/statements,
        // GET /cloud?view=capabilities
        let Some(key) = bearer_digest(parts) else {
            return Err(Box::new(reply_response(ColdReply::error(
                401,
                "unauthorized",
            ))));
        };
        let admin = self.admin.clone();
        let key_for_caller = key.clone();
        let caller = match self
            .lookups
            .submit(move |c| claims::caller(&ReadConnection(c), &key, &admin, false, false))
            .await
        {
            Ok(Ok(caller)) => caller,
            Ok(Err(refusal)) => {
                return Err(Box::new(
                    Reply {
                        status: refusal.0,
                        body: refusal.1,
                    }
                    .response(),
                ));
            }
            Err(_) => return Err(Box::new(crate::busy("credential-lookup"))),
        };
        match (method, path, caller) {
            ("PUT", "/preference", Some(_)) => Err(Box::new(reply_response(ColdReply::error(
                403,
                "the admin token is required to set run preference",
            )))),
            ("POST", "/master-roster", Some(_)) => Err(Box::new(reply_response(ColdReply::error(
                403,
                "the admin token is required to publish the master roster",
            )))),
            ("POST", "/mesh/identity" | "/mesh/statements", Some(_)) => {
                Err(Box::new(reply_response(ColdReply::error(
                    403,
                    "the admin token is required for mesh uploads",
                ))))
            }
            ("PUT", "/preference", None)
            | ("POST", "/master-roster" | "/mesh/identity" | "/mesh/statements", None) => {
                if let Err((status, msg)) = check_api_json_headers(parts, crate::BODY_LIMIT) {
                    return Err(Box::new(reply_response(ColdReply::error(status, &msg))));
                }
                Ok(ColdCaller::Admin)
            }
            ("GET", "/master-roster", None) => Err(Box::new(reply_response(ColdReply::error(
                403,
                "a matching enrolled node identity is required",
            )))),
            ("GET", "/master-roster", Some(node)) => {
                let mut hdrs = parts.headers.get_all("x-brigade-node-id").iter();
                let valid_node_hdr = match (hdrs.next(), hdrs.next()) {
                    (Some(v), None) => v.to_str().ok() == Some(node.as_str()),
                    _ => false,
                };
                if !valid_node_hdr {
                    return Err(Box::new(reply_response(ColdReply::error(
                        403,
                        "a matching enrolled node identity is required",
                    ))));
                }
                Ok(ColdCaller::Node {
                    id: node,
                    bearer_digest: key_for_caller,
                })
            }
            (_, _, None) => Ok(ColdCaller::Admin),
            (_, _, Some(node)) => Ok(ColdCaller::Node {
                id: node,
                bearer_digest: key_for_caller,
            }),
        }
    }

    pub async fn handle(
        &self,
        parts: &Parts,
        caller: ColdCaller,
        body: &[u8],
    ) -> Option<Response<Body>> {
        let method = parts.method.as_str();
        let path = parts.uri.path();
        let query = parts.uri.query().map(str::to_owned);
        match (method, path) {
            ("GET", "/cloud") if cold::is_cloud_capabilities(query.as_deref()) => {
                Some(reply_response(cold::cloud_capabilities_reply()))
            }
            ("GET", "/audit") => {
                let res = self
                    .readers
                    .submit(move |c| Ok(audit::handle_get(c, query.as_deref())))
                    .await;
                Some(match res {
                    Ok(reply) => reply_response(reply),
                    Err(_) => reader_timeout(),
                })
            }
            ("GET", "/mesh/identity") => {
                let res = self
                    .readers
                    .submit(move |c| Ok(identity::handle_get_native(c)))
                    .await;
                match res {
                    Ok(Some(reply)) => Some(reply_response(reply)),
                    Ok(None) => None,
                    Err(_) => Some(reader_timeout()),
                }
            }
            ("GET", "/preference") => {
                let res = self
                    .readers
                    .submit(move |c| Ok(preference::handle_get(c)))
                    .await;
                Some(match res {
                    Ok(reply) => reply_response(reply),
                    Err(_) => reader_timeout(),
                })
            }
            ("PUT", "/preference") => {
                let writer = self.writer.as_ref()?;
                if let Err(msg) = cold::scan_json_bounds(body) {
                    return Some(reply_response(ColdReply::error(400, &msg)));
                }
                let fields = match preference::parse_put_body(body) {
                    Ok(f) => f,
                    Err(msg) => return Some(reply_response(ColdReply::error(400, &msg))),
                };
                let cmd = preference::PutPreferenceCommand {
                    fields,
                    clock: self.clock.clone(),
                };
                Some(submit_command(writer, cmd, body.len()).await)
            }
            ("GET", "/master-roster") => {
                let ColdCaller::Node {
                    id: node_id,
                    bearer_digest,
                } = caller
                else {
                    return Some(reply_response(ColdReply::error(
                        403,
                        "a matching enrolled node identity is required",
                    )));
                };
                let res = self
                    .readers
                    .submit(move |c| {
                        Ok(master_roster::handle_get(c, &node_id, Some(&bearer_digest)))
                    })
                    .await;
                Some(match res {
                    Ok(reply) => reply_response(reply),
                    Err(_) => reader_timeout(),
                })
            }
            ("GET", "/dashboard/sessions") => {
                let clock = self.clock.clone();
                let res = self
                    .readers
                    .submit(move |c| {
                        Ok(enrollment::handle_get_sessions(
                            c,
                            query.as_deref(),
                            clock.as_deref(),
                        ))
                    })
                    .await;
                Some(match res {
                    Ok(reply) => reply_response(reply),
                    Err(_) => reader_timeout(),
                })
            }
            ("POST", "/dashboard/enrollment") => {
                let writer = self.writer.as_ref()?;
                let Ok(map) = enrollment::parse_unique_json_object(body) else {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                };
                if map.keys().any(|k| k != "label") {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                }
                let Ok(label) = enrollment::validate_label(map.get("label")) else {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                };
                let cmd = enrollment::MintEnrollmentCommand {
                    label,
                    clock: self.clock.clone(),
                };
                Some(submit_command(writer, cmd, body.len()).await)
            }
            ("POST", "/dashboard/sessions") => {
                let writer = self.writer.as_ref()?;
                let Ok(map) = enrollment::parse_unique_json_object(body) else {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                };
                if map.len() != 2 || map.get("action").and_then(|v| v.as_str()) != Some("revoke") {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                }
                let Some(session_id) = map.get("session_id").and_then(|v| v.as_str()) else {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                };
                if !enrollment::valid_session_id(session_id) {
                    return Some(reply_response(ColdReply::error(
                        400,
                        "dashboard request refused",
                    )));
                }
                let cmd = enrollment::RevokeSessionCommand {
                    session_id: session_id.to_owned(),
                    clock: self.clock.clone(),
                };
                Some(submit_command(writer, cmd, body.len()).await)
            }
            ("POST", "/findings") => {
                let writer = self.writer.as_ref()?;
                if body.len() > findings::BODY_LIMIT {
                    return Some(reply_response(
                        findings::FindingError::new(
                            "request body exceeds 16384 bytes",
                            "finding_invalid",
                            413,
                        )
                        .to_reply(),
                    ));
                }
                let ColdCaller::Findings {
                    admin,
                    caller,
                    bearer_digest,
                } = caller
                else {
                    return Some(reply_response(
                        findings::FindingError::new("unauthorized", "finding_unauthorized", 401)
                            .to_reply(),
                    ));
                };
                if let Err(msg) = cold::scan_json_bounds(body) {
                    return Some(reply_response(
                        findings::FindingError::invalid(msg).to_reply(),
                    ));
                }
                let Ok(raw_str) = std::str::from_utf8(body) else {
                    return Some(reply_response(
                        findings::FindingError::invalid("body is not valid JSON").to_reply(),
                    ));
                };
                let Ok(raw) = parse_json(raw_str) else {
                    return Some(reply_response(
                        findings::FindingError::invalid("body is not valid JSON").to_reply(),
                    ));
                };
                if let Err(msg) = cold::check_decoded_json_bounds(&raw) {
                    return Some(reply_response(
                        findings::FindingError::invalid(msg).to_reply(),
                    ));
                }
                if matches!(raw, brigade_hub::policy::PyValue::Null) {
                    return Some(reply_response(
                        findings::FindingError::invalid("body must be a JSON object or array")
                            .to_reply(),
                    ));
                }
                let cmd = findings::FindingsCommand {
                    raw,
                    admin,
                    caller,
                    bearer_digest,
                    clock: self.clock.clone(),
                };
                Some(submit_command(writer, cmd, body.len()).await)
            }
            ("POST", "/master-roster") => {
                let writer = self.writer.as_ref()?;
                let parsed = match cold::parse_api_json_body(body) {
                    Ok(v) => v,
                    Err(msg) => return Some(reply_response(ColdReply::error(400, &msg))),
                };
                let pub_req = match master_roster::parse_publish_body(&parsed) {
                    Ok(p) => p,
                    Err(reply) => return Some(reply_response(reply)),
                };
                let cmd = master_roster::PublishMasterRosterCommand {
                    parsed: pub_req,
                    clock: self.clock.clone(),
                };
                Some(submit_command(writer, cmd, body.len()).await)
            }
            ("POST", "/mesh/identity") => {
                if cold::contains_oversized_int(body) {
                    return None;
                }
                let writer = self.writer.as_ref()?;
                let parsed = match cold::parse_api_json_body(body) {
                    Ok(v) => v,
                    Err(msg) => return Some(reply_response(ColdReply::error(400, &msg))),
                };
                let cmd = match identity::parse_upload_identity(&parsed, &self.storage_policy) {
                    Ok(c) => c,
                    Err(reply) => return Some(reply_response(reply)),
                };
                submit_command_or_python(writer, cmd, body.len()).await
            }
            ("POST", "/mesh/statements") => {
                if cold::contains_oversized_int(body) {
                    return None;
                }
                let writer = self.writer.as_ref()?;
                let parsed = match cold::parse_api_json_body(body) {
                    Ok(v) => v,
                    Err(msg) => return Some(reply_response(ColdReply::error(400, &msg))),
                };
                let cmd = match identity::parse_upload_statement(&parsed, self.clock.clone()) {
                    Ok(c) => c,
                    Err(reply) => return Some(reply_response(reply)),
                };
                submit_command_or_python(writer, cmd, body.len()).await
            }
            ("POST", "/messages") => {
                if !parts.headers.contains_key("content-length") {
                    return None;
                }
                let Ok(parsed) = cold::parse_api_json_body(body) else {
                    return None;
                };
                let deduped = cold::dedup_pyvalue(&parsed);
                let action = deduped
                    .as_object()
                    .and_then(|entries| entries.iter().find(|(k, _)| k == "action"))
                    .and_then(|(_, v)| match v {
                        PyValue::Str(s) => Some(s.as_str()),
                        _ => None,
                    })?;
                if !action.starts_with("events_") {
                    return None;
                }
                let ColdCaller::Messages { caller } = caller else {
                    return None;
                };
                let Some(principal) = caller else {
                    return Some(reply_response(ColdReply::error(
                        403,
                        "a node principal is required",
                    )));
                };
                if !self.events {
                    return Some(reply_response(events::handle_disabled()));
                }
                match action {
                    "events_list" => Some(reply_response(events::handle_events_list(&deduped))),
                    "events_unsubscribe" => {
                        let writer = self.writer.as_ref()?;
                        let sid = match events::parse_unsubscribe(&deduped, &principal) {
                            Ok(s) => s,
                            Err(reply) => return Some(reply_response(reply)),
                        };
                        let cmd = events::UnsubscribeCommand {
                            caller: principal,
                            sid,
                        };
                        Some(submit_command(writer, cmd, body.len()).await)
                    }
                    // Outbound webhook callback verification stays on the Python upstream.
                    "events_subscribe" => None,
                    _ => Some(reply_response(events::handle_unknown_action())),
                }
            }
            _ => None,
        }
    }
}
