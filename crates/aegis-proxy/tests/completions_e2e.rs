use std::net::SocketAddr;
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

async fn mock_basalt_completions(body: axum::Json<Value>) -> Response {
    let stream = body
        .0
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    if stream {
        let sse = concat!(
            "data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"reasoning_content\":\"thinking...\"}}]}\n\n",
            "data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"Hola \"}}]}\n\n",
            "data: {\"id\":\"cmpl-1\",\"choices\":[{\"delta\":{\"content\":\"mundo\"}}]}\n\n",
            "data: {\"id\":\"cmpl-1\",\"choices\":[],\"usage\":{\"prompt_tokens\":42,\"completion_tokens\":12,\"completion_tokens_details\":{\"reasoning_tokens\":5}}}\n\n",
            "data: [DONE]\n\n"
        );
        let mut resp = Response::new(Body::from(sse));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp
    } else {
        let payload = json!({
            "id": "cmpl-2",
            "object": "chat.completion",
            "choices": [{
                "index": 0,
                "message": {"role": "assistant", "content": "OK"},
                "finish_reason": "stop"
            }],
            "usage": {
                "prompt_tokens": 15,
                "completion_tokens": 3,
                "total_tokens": 18
            }
        });
        let mut resp = Response::new(Body::from(payload.to_string()));
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        resp
    }
}

#[tokio::test]
async fn e2e_streaming_nonstreaming_control_plane_and_linux_attribution() {
    // 1. Start mock Basalt upstream
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route("/v1/chat/completions", post(mock_basalt_completions));
    tokio::spawn(async move {
        axum::serve(mock_listener, mock_app).await.unwrap();
    });

    // 2. Bind Data Plane & Control Plane on separate ports
    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let mut cfg = AegisConfig::default();
    cfg.server.data_bind = data_addr;
    cfg.server.admin_bind = admin_addr;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.upstreams.get_mut("basalt-local").unwrap().base_url = format!("http://{mock_addr}");

    let state = GatewayState::new(cfg, data_addr).unwrap();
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

    // 3. Streaming request
    let stream_resp = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "qwen4",
            "stream": true,
            "messages": [{"role": "user", "content": "hola"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(stream_resp.status(), StatusCode::OK);
    let sse_text = stream_resp.text().await.unwrap();
    assert!(sse_text.contains("Hola "));
    assert!(sse_text.contains("data: [DONE]"));

    // 4. Non-streaming request
    let non_stream = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .json(&json!({
            "model": "qwen4",
            "stream": false,
            "messages": [{"role": "user", "content": "ping"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(non_stream.status(), StatusCode::OK);
    let non_stream_json: Value = non_stream.json().await.unwrap();
    assert_eq!(non_stream_json["choices"][0]["message"]["content"], "OK");

    // Allow spawned SSE completion handler a brief moment to finalize telemetry
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 5. Inspect Control Plane snapshot
    let snap: GatewaySnapshot = client
        .get(format!("http://{admin_addr}/_admin/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(snap.total_requests, 2);
    assert_eq!(snap.total_errors, 0);
    assert_eq!(snap.total_prompt_tokens, 57);
    assert_eq!(snap.total_completion_tokens, 15);
    assert_eq!(snap.total_reasoning_tokens, 5);
    assert_eq!(snap.recent_requests.len(), 2);

    #[cfg(target_os = "linux")]
    {
        let last = &snap.recent_requests[0];
        assert_eq!(last.auth_source, "local_proc_uid");
        assert_eq!(last.pid, Some(std::process::id()));
        assert!(last.process_name.is_some());
    }

    // 6. Verify Prometheus /metrics and embedded /_ui
    let metrics = client
        .get(format!("http://{admin_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("aegis_requests_total 2"));
    assert!(metrics.contains("aegis_process_vram_mib 0.00"));

    let ui = client
        .get(format!("http://{admin_addr}/_ui"))
        .send()
        .await
        .unwrap();
    assert_eq!(ui.status(), StatusCode::OK);
    assert!(ui.text().await.unwrap().contains("AEGIS-GW"));
}

async fn mock_echo_anonymized_sse(body: axum::Json<Value>) -> Response {
    let prompt = body.0["messages"][0]["content"]
        .as_str()
        .unwrap_or("")
        .to_string();
    // Assert upstream NEVER received the real Spanish DNI, IBAN, or internal IP
    assert!(!prompt.contains("12345678Z"), "real DNI leaked to upstream!");
    assert!(!prompt.contains("ES91 2100 0418 4502 0005 1332"), "real IBAN leaked!");
    assert!(!prompt.contains("192.168.10.42"), "real IP leaked!");
    assert!(prompt.contains("<DNI_1>"));
    assert!(prompt.contains("<IBAN_1>"));
    assert!(prompt.contains("198.51.100.1"));

    // Simulate LLM streaming the placeholders split arbitrarily across SSE chunks!
    let sse = concat!(
        "data: {\"id\":\"cmpl-anon\",\"choices\":[{\"delta\":{\"content\":\"Confirmado <DN\"}}]}\n\n",
        "data: {\"id\":\"cmpl-anon\",\"choices\":[{\"delta\":{\"content\":\"I_1> y cuenta <IB\"}}]}\n\n",
        "data: {\"id\":\"cmpl-anon\",\"choices\":[{\"delta\":{\"content\":\"AN_1> en 198.51.\"}}]}\n\n",
        "data: {\"id\":\"cmpl-anon\",\"choices\":[{\"delta\":{\"content\":\"100.1 OK\"}}]}\n\n",
        "data: {\"id\":\"cmpl-anon\",\"choices\":[],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":10}}\n\n",
        "data: [DONE]\n\n"
    );
    let mut resp = Response::new(Body::from(sse));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp
}

#[tokio::test]
async fn e2e_streaming_anonymize_rehydrate_trace_and_playground() {
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route("/v1/chat/completions", post(mock_echo_anonymized_sse));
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

    let state = GatewayState::new(cfg, data_addr).unwrap();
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
    let resp = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("x-gw-mode", "anonymize")
        .header("x-gw-session", "e2e-sess")
        .json(&json!({
            "model": "qwen4",
            "stream": true,
            "messages": [{
                "role": "user",
                "content": "DNI 12345678Z, IBAN ES91 2100 0418 4502 0005 1332, IP 192.168.10.42"
            }]
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-aegis-redacted").unwrap().to_str().unwrap(),
        "3"
    );
    let sse_text = resp.text().await.unwrap();
    // Downstream client MUST receive rehydrated originals cleanly despite split chunks!
    assert!(sse_text.contains("12345678Z"), "DNI was not rehydrated: {sse_text}");
    assert!(
        sse_text.contains("ES91 2100 0418 4502 0005 1332"),
        "IBAN was not rehydrated: {sse_text}"
    );
    assert!(
        sse_text.contains("192.168.10.42"),
        "IP was not rehydrated: {sse_text}"
    );
    assert!(!sse_text.contains("<DNI_1>"));

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Verify Diff Trace Inspector endpoint
    let trace: Value = client
        .get(format!("http://{admin_addr}/_admin/traces/1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(trace["original_prompt"].as_str().unwrap().contains("12345678Z"));
    assert!(trace["anonymized_prompt"].as_str().unwrap().contains("<DNI_1>"));
    assert!(trace["raw_llm_output"].as_str().unwrap().contains("<DNI_1>"));
    assert!(trace["rehydrated_output"].as_str().unwrap().contains("12345678Z"));

    // Verify Playground endpoint
    let pg: Value = client
        .post(format!("http://{admin_addr}/_admin/playground"))
        .json(&json!({"text": "Clave AKIAIOSFODNN7EXAMPLE y DNI 12345678Z"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pg["redactions"].as_array().unwrap().len(), 2);
    assert!(pg["anonymized"].as_str().unwrap().contains("<SECRET_1>"));
    assert!(pg["rehydrated"].as_str().unwrap().contains("AKIAIOSFODNN7EXAMPLE"));
}

#[tokio::test]
async fn e2e_hybrid_divert_blake3_cache_and_rpm_limit() {
    use aegis_core::{AuthKeyConfig, Priority, UpstreamConfig};

    // Mock local sovereign Basalt server
    let local_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = local_listener.local_addr().unwrap();
    let local_app = Router::new().route("/v1/chat/completions", post(mock_basalt_completions));
    tokio::spawn(async move {
        axum::serve(local_listener, local_app).await.unwrap();
    });

    // Mock cloud server that panics if a SecretKey ever reaches it!
    let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cloud_addr = cloud_listener.local_addr().unwrap();
    let cloud_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            panic!("hybrid mode failed to divert SecretKey away from cloud!");
            #[allow(unreachable_code)]
            StatusCode::INTERNAL_SERVER_ERROR
        }),
    );
    tokio::spawn(async move {
        axum::serve(cloud_listener, cloud_app).await.unwrap();
    });

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let mut cfg = AegisConfig::default();
    cfg.server.data_bind = data_addr;
    cfg.server.admin_bind = admin_addr;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.upstreams.get_mut("basalt-local").unwrap().base_url = format!("http://{local_addr}");
    cfg.upstreams.insert(
        "cloud-mock".to_string(),
        UpstreamConfig {
            base_url: format!("http://{cloud_addr}"),
            max_in_flight: 4,
            max_queue_depth: 8,
            queue_timeout_ms: 5000,
            request_timeout_ms: 10000,
            models: vec!["gpt-cloud".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg.auth.keys.push(AuthKeyConfig {
        key: "agw_test_rpm".to_string(),
        key_env: None,
        user: "tester".to_string(),
        team: Some("secops".to_string()),
        role: "dev".to_string(),
        default_priority: Priority::High,
        max_tokens_cap: Some(256),
        rpm_limit: Some(2),
    });

    let state = GatewayState::new(cfg, data_addr).unwrap();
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
    let body = json!({
        "model": "gpt-cloud",
        "stream": false,
        "messages": [{"role": "user", "content": "Analiza la clave AKIAIOSFODNN7EXAMPLE"}]
    });

    // Request 1: targets gpt-cloud in hybrid mode -> MUST divert to basalt-local (miss BLAKE3 cache)
    let r1 = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("authorization", "Bearer agw_test_rpm")
        .header("x-gw-mode", "hybrid")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // Request 2: same prompt -> MUST divert AND hit BLAKE3 span cache!
    let r2 = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("authorization", "Bearer agw_test_rpm")
        .header("x-gw-mode", "hybrid")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    // Request 3: exceeds rpm_limit=2 -> MUST return 429 Too Many Requests with Retry-After
    let r3 = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("authorization", "Bearer agw_test_rpm")
        .header("x-gw-mode", "hybrid")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r3.headers().contains_key("retry-after"));

    let snap: GatewaySnapshot = client
        .get(format!("http://{admin_addr}/_admin/snapshot"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap.hybrid_diverts, 2);
    assert_eq!(snap.cache_hits, 1);
    assert_eq!(snap.cache_misses, 1);
}
