#[allow(dead_code)]
mod support;

use brigade_fleet_client::{
    CLOUD_ADMIT_TTL_SECONDS, CLOUD_BOUND_TTL_SECONDS, CloudAdmitRequest, FleetClient,
    FleetSettings, Secret,
};
use serde_json::json;
use support::{MockHub, Reply};

fn test_client(hub_url: String) -> FleetClient {
    let settings = FleetSettings {
        hub_url,
        node_token: Secret::new("node-tok-test"),
        admin_token: Secret::default(),
    };
    FleetClient::new(settings, "550e8400-e29b-41d4-a716-446655440000")
}

#[tokio::test]
async fn cloud_admit_bind_renew_release_and_fetch_round_trip() {
    let hub = MockHub::start(|_, req| match (req.method.as_str(), req.target.as_str()) {
        ("POST", "/cloud") => {
            let body = req.json();
            let action = body["action"].as_str().unwrap_or("");
            let lease_id = body["lease_id"].as_str().unwrap_or("l-1");
            match action {
                "admit" => Reply::Json(
                    200,
                    json!({
                        "admitted": true,
                        "lease": {
                            "lease_id": lease_id,
                            "provider": body["provider"],
                            "state": "admitted",
                            "holder": "SECRET-MUST-BE-STRIPPED"
                        }
                    }),
                ),
                "bind" => Reply::Json(
                    200,
                    json!({
                        "bound": true,
                        "lease": {
                            "lease_id": lease_id,
                            "provider_task_id": body["provider_task_id"],
                            "state": "bound"
                        }
                    }),
                ),
                "renew" => Reply::Json(
                    200,
                    json!({
                        "renewed": true,
                        "lease": { "lease_id": lease_id, "state": "bound" }
                    }),
                ),
                "release" => Reply::Json(
                    200,
                    json!({
                        "released": true,
                        "lease": { "lease_id": lease_id, "state": body["state"] }
                    }),
                ),
                _ => Reply::Json(400, json!({"error": "unexpected action"})),
            }
        }
        ("GET", "/cloud") => Reply::Json(
            200,
            json!({
                "leases": [{
                    "lease_id": "lease-abc",
                    "provider": "cursor-cloud",
                    "provider_task_id": "bc-123",
                    "state": "bound",
                    "holder": "SECRET-MUST-BE-STRIPPED"
                }],
                "policy": { "global_limit": 4 }
            }),
        ),
        _ => Reply::Json(404, json!({"error": "not found"})),
    })
    .await;

    let client = test_client(format!("http://{}", hub.addr));

    // 1. Admit strips sha256: prefix and strips secret holder field from returned lease.
    let admit = client
        .admit_cloud(CloudAdmitRequest {
            provider: "cursor-cloud",
            repo: Some("https://github.com/org/repo"),
            label: Some("cursor-cloud:org/repo:abcd1234"),
            prompt_hash: Some("sha256:deadbeef"),
            conductor: None,
            ttl_seconds: CLOUD_ADMIT_TTL_SECONDS,
            lease_id: None,
            holder: None,
        })
        .await;
    assert!(admit.granted, "admit should succeed: {admit:?}");
    assert_eq!(admit.reason, "ok");
    let lease_obj = admit.lease.as_ref().expect("lease object");
    let lease_id = lease_obj["lease_id"].as_str().unwrap().to_string();
    assert!(!lease_obj.contains_key("holder"), "holder must be stripped");
    let holder = admit.holder.clone().expect("local holder fence");

    // 2. Bind
    let bind = client
        .bind_cloud(
            &lease_id,
            "bc-123",
            Some("run-123"),
            Some(&holder),
            Some(CLOUD_BOUND_TTL_SECONDS),
        )
        .await;
    assert!(bind.granted);

    // 3. Renew
    let renew = client
        .renew_cloud(&lease_id, Some(&holder), CLOUD_BOUND_TTL_SECONDS)
        .await;
    assert!(renew.granted);

    // 4. Fetch snapshot sanitizes leases
    let snap = client.fetch_cloud(false).await.expect("fetch_cloud");
    assert_eq!(snap.leases.len(), 1);
    assert_eq!(snap.leases[0]["provider_task_id"], "bc-123");
    assert!(!snap.leases[0].contains_key("holder"));
    assert_eq!(snap.policy["global_limit"], 4);

    // 5. Release
    let rel = client
        .release_cloud(&lease_id, "completed", Some(&holder))
        .await;
    assert!(rel.granted);

    // Verify prompt_hash had sha256: stripped on wire.
    let recorded = hub.requests();
    assert_eq!(recorded[0].json()["prompt_hash"], "deadbeef");
    assert_eq!(
        recorded[0].header("authorization"),
        Some("Bearer node-tok-test")
    );
}

#[tokio::test]
async fn cloud_admit_fails_closed_on_refusal_auth_and_missing_hub() {
    let hub = MockHub::start(|idx, _| match idx {
        0 => Reply::Json(409, json!({"admitted": false, "reason": "limit-reached"})),
        1 => Reply::Json(403, json!({"error": "forbidden"})),
        _ => Reply::Drop,
    })
    .await;

    let client = test_client(format!("http://{}", hub.addr));
    let refused = client
        .admit_cloud(CloudAdmitRequest {
            provider: "devin-cloud",
            ..CloudAdmitRequest::default()
        })
        .await;
    assert!(!refused.granted);
    assert_eq!(refused.reason, "refused");

    let auth = client
        .admit_cloud(CloudAdmitRequest {
            provider: "devin-cloud",
            ..CloudAdmitRequest::default()
        })
        .await;
    assert!(!auth.granted);
    assert_eq!(auth.reason, "auth-failed");

    let dropped = client
        .admit_cloud(CloudAdmitRequest {
            provider: "devin-cloud",
            ..CloudAdmitRequest::default()
        })
        .await;
    assert!(!dropped.granted);
    assert_eq!(dropped.reason, "hub-unavailable");

    // No hub configured fails closed without touching network.
    let no_hub = test_client(String::new());
    let d = no_hub
        .admit_cloud(CloudAdmitRequest {
            provider: "cursor-cloud",
            ..CloudAdmitRequest::default()
        })
        .await;
    assert!(!d.granted);
    assert_eq!(d.reason, "no-hub");
}
