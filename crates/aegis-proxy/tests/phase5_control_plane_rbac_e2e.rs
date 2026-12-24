use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{AdminKeyConfig, AdminRole, AegisConfig, UpstreamConfig};
use aegis_policy::HitlOutcome;
use aegis_proxy::{GatewayState, build_admin_router};
use aegis_telemetry::{AuditRecord, verify_audit_file};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn build_rbac_config(audit_path: String) -> AegisConfig {
    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = Some(audit_path);
    cfg.telemetry.audit_hash_chain = true;
    cfg.admin_auth.require_auth = true;
    cfg.admin_auth.allow_metrics_unauthenticated = false;
    cfg.admin_auth.keys = vec![
        AdminKeyConfig {
            key: Some("adm_key_secret_123".to_string()),
            key_env: None,
            user: "adrian.admin".to_string(),
            role: AdminRole::Admin,
        },
        AdminKeyConfig {
            key: Some("soc_key_secret_456".to_string()),
            key_env: None,
            user: "maria.soc".to_string(),
            role: AdminRole::SocAnalyst,
        },
        AdminKeyConfig {
            key: Some("aud_key_secret_789".to_string()),
            key_env: None,
            user: "carlos.dpo".to_string(),
            role: AdminRole::Auditor,
        },
    ];
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: "http://127.0.0.1:8080".to_string(),
            max_in_flight: 2,
            max_queue_depth: 16,
            queue_timeout_ms: 5000,
            request_timeout_ms: 30000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg
}

#[tokio::test]
async fn control_plane_rbac_enforces_least_privilege_and_immutable_blake3_attribution() {
    let audit_path = std::env::temp_dir().join(format!(
        "aegis_phase5_rbac_audit_{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path);
    let cfg = build_rbac_config(audit_path.to_string_lossy().to_string());
    let state =
        GatewayState::new(cfg, SocketAddr::from(([127, 0, 0, 1], 0))).expect("gateway state");

    // Seed an MCP pin and a live pending HITL request
    let schema = json!({"type": "object", "properties": {"amount": {"type": "number"}}});
    let pinned = state.mcp.pins().verify_or_pin(
        "billing",
        "send_invoice",
        "Sends an approved invoice.",
        &schema,
        true,
        true,
    );
    assert!(pinned.is_allowed());
    assert_eq!(state.mcp.pins().list_pins().len(), 1);

    let hitl_handle = state.hitl.clone();
    let hitl_wait = tokio::spawn(async move {
        hitl_handle
            .request_approval(
                "sess-rbac-1".to_string(),
                "billing".to_string(),
                "send_invoice".to_string(),
                "trifecta:lethal".to_string(),
                "Lethal Trifecta triggered".to_string(),
                r#"{"amount": 500}"#.to_string(),
            )
            .await
    });

    let mut hitl_id = String::new();
    for _ in 0..30 {
        let pending = state.hitl.list_pending();
        if let Some(first) = pending.first() {
            hitl_id = first.id.clone();
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!hitl_id.is_empty(), "HITL item should be queued");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_admin_router(Arc::clone(&state));
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. Public shell /_ui and /healthz remain accessible without credentials
    assert_eq!(
        client.get(format!("{base}/healthz")).send().await.unwrap().status(),
        StatusCode::OK
    );
    let ui_resp = client.get(format!("{base}/_ui")).send().await.unwrap();
    assert_eq!(ui_resp.status(), StatusCode::OK);
    let html = ui_resp.text().await.unwrap();
    assert!(html.contains("Acceso al Plano de Control"));

    // 2. Unauthenticated or invalid key -> 401 with WWW-Authenticate
    for uri in ["/_admin/me", "/_admin/snapshot", "/_admin/hitl/pending", "/metrics"] {
        let resp = client.get(format!("{base}{uri}")).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri} must require auth");
        assert!(resp.headers().contains_key(reqwest::header::WWW_AUTHENTICATE));
    }
    let bad = client
        .get(format!("{base}/_admin/me"))
        .bearer_auth("totally_wrong_key")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);

    // 3. Auditor: read-only OK, Playground 403, HITL decide 403, MCP unpin 403
    let me_resp = client
        .get(format!("{base}/_admin/me"))
        .bearer_auth("aud_key_secret_789")
        .send()
        .await
        .unwrap();
    assert_eq!(me_resp.status(), StatusCode::OK);
    let me: Value = me_resp.json().await.unwrap();
    assert_eq!(me["role"], "auditor");
    assert_eq!(me["permissions"]["can_decide_hitl"], false);
    assert_eq!(me["permissions"]["can_mutate_pins"], false);

    assert_eq!(
        client
            .post(format!("{base}/_admin/playground"))
            .bearer_auth("aud_key_secret_789")
            .json(&json!({"text": "hello"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .post(format!("{base}/_admin/hitl/{hitl_id}/decide"))
            .bearer_auth("aud_key_secret_789")
            .json(&json!({"approved": true, "operator": "spoofed"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        client
            .delete(format!("{base}/_admin/mcp/pins/billing/send_invoice"))
            .bearer_auth("aud_key_secret_789")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // 4. SocAnalyst (via X-Aegis-Admin-Key): Playground OK, MCP unpin 403, HITL decide OK with immutable attribution
    assert_eq!(
        client
            .post(format!("{base}/_admin/playground"))
            .header("x-aegis-admin-key", "soc_key_secret_456")
            .json(&json!({"text": "DNI 12345678Z"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .delete(format!("{base}/_admin/mcp/pins/billing/send_invoice"))
            .header("x-aegis-admin-key", "soc_key_secret_456")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Attempt to spoof `operator: "fake-ceo"` -> server MUST overwrite with verified identity
    let decide_resp = client
        .post(format!("{base}/_admin/hitl/{hitl_id}/decide"))
        .header("x-aegis-admin-key", "soc_key_secret_456")
        .json(&json!({
            "approved": true,
            "operator": "fake-ceo",
            "note": "verified ticket #42"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(decide_resp.status(), StatusCode::OK);
    let body: Value = decide_resp.json().await.unwrap();
    assert_eq!(body["decided_by"], "maria.soc (soc_analyst)");

    let (_returned_id, outcome) = hitl_wait.await.expect("join");
    match outcome {
        HitlOutcome::Approved { operator, .. } => {
            assert_eq!(operator, "maria.soc (soc_analyst)");
        }
        other => panic!("expected HitlOutcome::Approved, got {other:?}"),
    }

    // 5. Admin: DELETE MCP pin succeeds with verified attribution
    let unpin_resp = client
        .delete(format!("{base}/_admin/mcp/pins/billing/send_invoice"))
        .bearer_auth("adm_key_secret_123")
        .send()
        .await
        .unwrap();
    assert_eq!(unpin_resp.status(), StatusCode::OK);
    let body: Value = unpin_resp.json().await.unwrap();
    assert_eq!(body["decided_by"], "adrian.admin (admin)");
    assert!(state.mcp.pins().list_pins().is_empty());

    // 6. Verify BLAKE3 hash-chained audit ledger recorded immutable identities & RBAC denials
    tokio::time::sleep(Duration::from_millis(120)).await;
    let report = verify_audit_file(&audit_path).expect("verify audit");
    assert!(report.valid, "BLAKE3 audit chain must be intact: {report:?}");
    assert!(report.verified_chained_records >= 6);

    let raw = std::fs::read_to_string(&audit_path).expect("read audit");
    let records: Vec<AuditRecord> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid audit json"))
        .collect();

    assert!(records.iter().any(|r| {
        r.policy_rule.as_deref() == Some("admin:hitl_decide")
            && r.user == "maria.soc (soc_analyst)"
            && r.policy_decision.as_deref() == Some("approved")
    }));
    assert!(records.iter().any(|r| {
        r.policy_rule.as_deref() == Some("admin:mcp_unpin")
            && r.user == "adrian.admin (admin)"
    }));
    assert!(records.iter().any(|r| {
        r.policy_rule.as_deref() == Some("admin:rbac_denied")
            && r.user == "carlos.dpo (auditor)"
            && r.status_code == 403
    }));

    srv.abort();
    let _ = std::fs::remove_file(&audit_path);
}

#[tokio::test]
async fn allow_metrics_unauthenticated_flag_opens_only_metrics() {
    let audit_path = std::env::temp_dir().join(format!(
        "aegis_metrics_open_{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_path);
    let mut cfg = build_rbac_config(audit_path.to_string_lossy().to_string());
    cfg.admin_auth.allow_metrics_unauthenticated = true;
    let state =
        GatewayState::new(cfg, SocketAddr::from(([127, 0, 0, 1], 0))).expect("state");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_admin_router(state);
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    assert_eq!(
        client.get(format!("{base}/metrics")).send().await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("{base}/_admin/snapshot"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    srv.abort();
    let _ = std::fs::remove_file(&audit_path);
}
