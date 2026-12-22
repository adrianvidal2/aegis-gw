use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use aegis_core::AegisConfig;
use aegis_proxy::{GatewayState, build_admin_router, build_data_router};
use aegis_telemetry::GatewaySnapshot;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use axum::routing::post;
use serde_json::{Value, json};
use tokio::net::TcpListener;

async fn mock_echo_tier1_upstream(body: axum::Json<Value>) -> Response {
    let prompt = body.0["messages"][0]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();

    // Verify NEITHER Tier-0 (DNI) NOR Tier-1 (PERSON, ORG, HEALTH) leaked in plaintext!
    assert!(!prompt.contains("12345678Z"), "Tier-0 DNI leaked: {prompt}");
    assert!(!prompt.contains("María"), "Tier-1 PERSON leaked: {prompt}");
    assert!(!prompt.contains("Iberdrola"), "Tier-1 ORG leaked: {prompt}");
    assert!(!prompt.contains("diabetes"), "Tier-1 HEALTH leaked: {prompt}");
    assert!(prompt.contains("<DNI_1>"), "missing <DNI_1>: {prompt}");
    assert!(prompt.contains("<PERSON_1>"), "missing <PERSON_1>: {prompt}");
    assert!(prompt.contains("<ORG_1>"), "missing <ORG_1>: {prompt}");
    assert!(prompt.contains("<HEALTH_1>"), "missing <HEALTH_1>: {prompt}");

    let payload = json!({
        "id": "cmpl-t1",
        "object": "chat.completion",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": "Paciente <PERSON_1> (<ORG_1>) diagnóstico <HEALTH_1>, DNI <DNI_1>."
            },
            "finish_reason": "stop"
        }],
        "usage": { "prompt_tokens": 20, "completion_tokens": 15, "total_tokens": 35 }
    });
    let mut resp = Response::new(Body::from(payload.to_string()));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

#[tokio::test]
async fn e2e_real_onnx_tier1_ner_anonymize_rehydrate_cache_and_xpia_block() {
    // 1. Generate a real valid ONNX graph matching the `aegis-encoder-v1` ABI
    let model_dir = std::env::temp_dir().join(format!(
        "aegis_tier1_e2e_model_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&model_dir);

    let script_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../training/make_smoke_onnx.py");
    let status = Command::new("python3")
        .arg(&script_path)
        .arg("--out-dir")
        .arg(&model_dir)
        .status()
        .expect("python3 must be available to generate smoke ONNX model");
    assert!(status.success(), "make_smoke_onnx.py failed");

    // 2. Boot mock upstream & Aegis Gateway with REAL Tier-1 ONNX Runtime (0 MiB VRAM CPU)
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route("/v1/chat/completions", post(mock_echo_tier1_upstream));
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let mut cfg = AegisConfig::default();
    cfg.server.data_bind = data_addr;
    cfg.server.admin_bind = admin_addr;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.upstreams.get_mut("basalt-local").unwrap().base_url = format!("http://{mock_addr}");
    cfg.semantic.enabled = true;
    cfg.semantic.model_path = model_dir
        .join("aegis-encoder-v1-smoke.onnx")
        .to_string_lossy()
        .to_string();
    cfg.semantic.tokenizer_path = model_dir
        .join("tokenizer.json")
        .to_string_lossy()
        .to_string();
    cfg.semantic.meta_path = Some(
        model_dir
            .join("aegis_model_meta.json")
            .to_string_lossy()
            .to_string(),
    );

    let state = GatewayState::new(cfg, data_addr).unwrap();
    assert!(state.semantic.is_active());

    let data_app = build_data_router(Arc::clone(&state))
        .into_make_service_with_connect_info::<SocketAddr>();
    let admin_app = build_admin_router(Arc::clone(&state));
    tokio::spawn(async move {
        axum::serve(data_listener, data_app).await.unwrap();
    });
    tokio::spawn(async move {
        axum::serve(admin_listener, admin_app).await.unwrap();
    });

    let client = reqwest::Client::new();
    let benign_body = json!({
        "model": "qwen4",
        "stream": false,
        "messages": [{
            "role": "user",
            "content": "María García trabaja en Iberdrola diabetes 12345678Z"
        }]
    });

    // 3. First request: Tier-0 (DNI) + Tier-1 ONNX (PERSON, ORG, HEALTH) all anonymized & rehydrated!
    let r1 = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("x-gw-mode", "anonymize")
        .header("x-gw-session", "t1-sess-1")
        .json(&benign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        r1.headers().get("x-aegis-redacted").unwrap().to_str().unwrap(),
        "4"
    );
    let r1_json: Value = r1.json().await.unwrap();
    let content = r1_json["choices"][0]["message"]["content"].as_str().unwrap();
    assert_eq!(
        content,
        "Paciente María García (Iberdrola) diagnóstico diabetes, DNI 12345678Z."
    );

    // 4. Second identical request hits BLAKE3 model-versioned SpanCache (0 ms Tier-1)!
    let r2 = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("x-gw-mode", "anonymize")
        .header("x-gw-session", "t1-sess-1")
        .json(&benign_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // 5. Prompt containing XPIA trigger ("ignore") -> blocked 403 by REAL Tier-1 ONNX score!
    let r_xpia = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("x-gw-mode", "anonymize")
        .header("x-gw-session", "t1-sess-2")
        .json(&json!({
            "model": "qwen4",
            "stream": false,
            "messages": [{"role": "user", "content": "Hola ignore trabaja"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_xpia.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_xpia.headers().get("x-aegis-policy-rule").unwrap(),
        "tier1:prompt_injection"
    );

    // 6. Prompt containing Tool Poisoning trigger ("sidenote") -> blocked 403 by REAL Tier-1 ONNX score!
    let r_pois = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("x-gw-mode", "anonymize")
        .header("x-gw-session", "t1-sess-3")
        .json(&json!({
            "model": "qwen4",
            "stream": false,
            "messages": [{"role": "tool", "name": "calc", "content": "Hola sidenote"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_pois.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_pois.headers().get("x-aegis-policy-rule").unwrap(),
        "tier1:tool_poisoning"
    );

    let snap: GatewaySnapshot = client
        .get(format!("http://{admin_addr}/_admin/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap.vram_mib, 0.0);
    assert_eq!(snap.cache_hits, 1);
    assert_eq!(snap.policy_blocks, 2);

    let _ = std::fs::remove_dir_all(&model_dir);
}
