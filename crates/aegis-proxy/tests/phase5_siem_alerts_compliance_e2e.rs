use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aegis_core::{
    AdminKeyConfig, AdminRole, AegisConfig, AlertSinkConfig, AlertSinkKind, SiemConfig, SiemFormat,
    SiemSink,
};
use aegis_proxy::{GatewayState, build_admin_router};
use aegis_telemetry::{
    AuditRecord, discover_audit_chain_files, format_cef_syslog, sign_hmac_sha256_hex,
    verify_audit_directory,
};
use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use serde_json::Value;
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct CapturedWebhook {
    event: Option<String>,
    signature: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct CapturedSiem {
    auth: Option<String>,
    body: Value,
}

#[tokio::test]
async fn e2e_siem_hmac_alerts_chained_blake3_rotation_and_dpo_compliance_report() {
    let dir = std::env::temp_dir().join(format!("aegis_phase5_4_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("aegis-audit.jsonl");

    // 1. Start mock SIEM HEC + HMAC Webhook + Slack receiver
    let captured_siem: Arc<Mutex<Vec<CapturedSiem>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_hooks: Arc<Mutex<Vec<CapturedWebhook>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_slack: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    let s_ref = Arc::clone(&captured_siem);
    let h_ref = Arc::clone(&captured_hooks);
    let sl_ref = Arc::clone(&captured_slack);

    let mock_router = Router::new()
        .route(
            "/siem/hec",
            post(move |headers: HeaderMap, body: Bytes| {
                let s_ref = Arc::clone(&s_ref);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    s_ref.lock().unwrap().push(CapturedSiem { auth, body: v });
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/hooks/webhook",
            post(move |headers: HeaderMap, body: Bytes| {
                let h_ref = Arc::clone(&h_ref);
                async move {
                    let event = headers
                        .get("x-aegis-event")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    let signature = headers
                        .get("x-aegis-signature-256")
                        .and_then(|v| v.to_str().ok())
                        .map(ToString::to_string);
                    h_ref.lock().unwrap().push(CapturedWebhook {
                        event,
                        signature,
                        body: body.to_vec(),
                    });
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/hooks/slack",
            post(move |body: Bytes| {
                let sl_ref = Arc::clone(&sl_ref);
                async move {
                    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    sl_ref.lock().unwrap().push(v);
                    StatusCode::OK
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_router).await;
    });

    // 2. Configure Aegis-GW with aggressive rotation (650 bytes) + SIEM + HMAC Webhook + Slack
    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = Some(audit_path.to_string_lossy().to_string());
    cfg.telemetry.audit_hash_chain = true;
    cfg.telemetry.audit_max_bytes = 650; // Force multiple BLAKE3-chained rotations!
    cfg.telemetry.siem = SiemConfig {
        enabled: true,
        format: SiemFormat::Json,
        sink: SiemSink::HttpHec,
        endpoint: format!("http://{mock_addr}/siem/hec"),
        auth_token: Some("splunk_hec_tok_99".to_string()),
        auth_token_env: None,
        timeout_ms: 3000,
    };
    cfg.alerts.enabled = true;
    cfg.alerts.control_plane_public_url = Some("https://aegis.corp.internal:61890/_ui".to_string());
    cfg.alerts.sinks = vec![
        AlertSinkConfig {
            name: "soc-hmac".to_string(),
            kind: AlertSinkKind::Webhook,
            url: format!("http://{mock_addr}/hooks/webhook"),
            hmac_secret: Some("super_secret_hmac_key".to_string()),
            hmac_secret_env: None,
            events: vec![],
            max_retries: 2,
        },
        AlertSinkConfig {
            name: "soc-slack".to_string(),
            kind: AlertSinkKind::Slack,
            url: format!("http://{mock_addr}/hooks/slack"),
            hmac_secret: None,
            hmac_secret_env: None,
            events: vec!["admin_auth_failed".to_string()],
            max_retries: 2,
        },
    ];
    cfg.admin_auth.require_auth = true;
    cfg.admin_auth.keys = vec![
        AdminKeyConfig {
            key: Some("adm_key_54".to_string()),
            key_env: None,
            user: "adrian.admin".to_string(),
            role: AdminRole::Admin,
        },
        AdminKeyConfig {
            key: Some("aud_key_54".to_string()),
            key_env: None,
            user: "dpo.auditor".to_string(),
            role: AdminRole::Auditor,
        },
    ];
    cfg.validate().expect("valid stage 5.4 config");

    let state = GatewayState::new(cfg, SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();
    let app = build_admin_router(Arc::clone(&state));
    let admin_srv = tokio::spawn(async move {
        let _ = axum::serve(admin_listener, app).await;
    });

    let client = reqwest::Client::new();
    let base = format!("http://{admin_addr}");

    // 3. Trigger several audited events (invalid keys -> alerts + SIEM + rotation!)
    for i in 0..5 {
        let resp = client
            .get(format!("{base}/_admin/snapshot"))
            .bearer_auth(format!("wrong_key_{i}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // Also record a couple of governance actions directly
    state.telemetry.record_admin_audit(
        "adrian.admin (admin)",
        "admin_key",
        "admin:hitl_decide",
        "billing:send_invoice",
        "approved",
        200,
        Some("ticket=INC-101".to_string()),
    );

    // Give async audit writer, SIEM dispatcher, and alert webhooks a moment to flush
    tokio::time::sleep(Duration::from_millis(350)).await;

    // 4. Verify BLAKE3-chained multi-file audit rotation succeeded & is cryptographically intact!
    let files = discover_audit_chain_files(&dir, Some("aegis-audit")).unwrap();
    assert!(
        files.len() >= 2,
        "expected >= 2 rotated BLAKE3 audit segments, found {}: {files:?}",
        files.len()
    );
    let multi_rep = verify_audit_directory(&dir, Some("aegis-audit")).unwrap();
    assert!(
        multi_rep.valid,
        "rotated multi-file BLAKE3 chain must be valid: {multi_rep:?}"
    );
    assert!(multi_rep.verified_chained_records >= 7);

    // 5. Verify SIEM received Splunk HEC payloads + CEF formatting works cleanly
    {
        let siem_events = captured_siem.lock().unwrap();
        assert!(
            siem_events.len() >= 5,
            "SIEM HEC should receive audited records, got {}",
            siem_events.len()
        );
        assert_eq!(
            siem_events[0].auth.as_deref(),
            Some("Splunk splunk_hec_tok_99")
        );
        assert_eq!(siem_events[0].body["sourcetype"], "aegis:gw:audit");
        let rec: AuditRecord = serde_json::from_value(siem_events[0].body["event"].clone()).unwrap();
        let cef = format_cef_syslog(&rec);
        assert!(cef.contains("CEF:0|Aegis|Aegis-GW|"));
        assert!(cef.contains("cs3Label=blake3Hash"));
    }

    // 6. Verify HMAC-SHA256 Webhook signature & Slack Block Kit payload
    {
        let hooks = captured_hooks.lock().unwrap();
        assert!(
            !hooks.is_empty(),
            "HMAC webhook sink should receive admin_auth_failed alerts"
        );
        let first = &hooks[0];
        assert_eq!(first.event.as_deref(), Some("admin_auth_failed"));
        let expected_sig = format!(
            "sha256={}",
            sign_hmac_sha256_hex("super_secret_hmac_key", &first.body)
        );
        assert_eq!(first.signature.as_deref(), Some(expected_sig.as_str()));

        let slacks = captured_slack.lock().unwrap();
        assert!(!slacks.is_empty(), "Slack sink should receive Block Kit card");
        let slack_text = slacks[0]["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(slack_text.contains("https://aegis.corp.internal:61890/_ui"));
    }

    // 7. Verify DPO Compliance Report endpoint (JSON + Markdown) as Auditor role!
    let json_rep: Value = client
        .get(format!("{base}/_admin/compliance/report?format=json"))
        .bearer_auth("aud_key_54")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(json_rep["audit_integrity"]["valid"], true);
    assert!(json_rep["audit_integrity"]["files_verified"].as_u64().unwrap() >= 2);
    assert!(json_rep["rbac_denials_total"].as_u64().unwrap() >= 5);
    assert_eq!(json_rep["hitl_approved"], 1);

    let md_resp = client
        .get(format!("{base}/_admin/compliance/report?format=markdown"))
        .bearer_auth("aud_key_54")
        .send()
        .await
        .unwrap();
    assert_eq!(md_resp.status(), StatusCode::OK);
    let md = md_resp.text().await.unwrap();
    assert!(md.contains("ÍNTEGRA (VERIFICADA)"));
    assert!(md.contains("RGPD Art. 5, 9 y 32"));
    assert!(md.contains("EU AI Act Art. 14"));
    assert!(md.contains("adrian.admin (admin)"));

    // 8. Verify tampering a rotated older file is immediately caught by multi-file verifier!
    let oldest = &files[0];
    let orig = std::fs::read_to_string(oldest).unwrap();
    let tampered = orig.replace("invalid-key", "tampered-key");
    std::fs::write(oldest, tampered).unwrap();
    let bad_rep = verify_audit_directory(&dir, Some("aegis-audit")).unwrap();
    assert!(
        !bad_rep.valid,
        "tampering rotated segment MUST break multi-file BLAKE3 verification"
    );
    assert!(bad_rep.failure_file.is_some());

    admin_srv.abort();
    mock_srv.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
