use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_core::{
    AdminKeyConfig, AdminRole, AegisConfig, AlertSinkConfig, AlertSinkKind, ConfidentialityLevel,
    EntityKind, GatewayMode, HaConfig, IntegrityLevel, McpServerConfig, SiemFormat,
    ToolCapability, TrifectaAction, UpstreamConfig,
};
use aegis_proxy::tls::serve_with_tls_and_shutdown;
use aegis_proxy::{GatewayState, build_admin_router, build_data_router};
use aegis_telemetry::verify_audit_file;
use axum::body::Body;
use axum::http::header;
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

// ============================================================================
// C1 — Redis HA Blackhole / Outage Timeout & Automatic Recovery
// ============================================================================

async fn start_chaos_redis(
    blackhole: Arc<AtomicBool>,
) -> (
    SocketAddr,
    Arc<Mutex<HashMap<String, Vec<u8>>>>,
    tokio::task::JoinHandle<()>,
) {
    let store: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
    let store_ref = Arc::clone(&store);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&store_ref);
            let bh = Arc::clone(&blackhole);
            tokio::spawn(async move {
                if bh.load(Ordering::SeqCst) {
                    // Simulate TCP blackhole: hold socket open without replying
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    return;
                }
                let mut reader = BufReader::new(socket);
                loop {
                    let Ok(Some(args)) = read_resp_array(&mut reader).await else {
                        break;
                    };
                    if args.is_empty() {
                        continue;
                    }
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    match cmd.as_str() {
                        "SETEX" if args.len() >= 4 => {
                            let key = String::from_utf8_lossy(&args[1]).to_string();
                            st.lock().unwrap().insert(key, args[3].clone());
                            let _ = reader.get_mut().write_all(b"+OK\r\n").await;
                        }
                        "GET" if args.len() >= 2 => {
                            let key = String::from_utf8_lossy(&args[1]).to_string();
                            let maybe = { st.lock().unwrap().get(&key).cloned() };
                            match maybe {
                                Some(bytes) => {
                                    let hdr = format!("${}\r\n", bytes.len());
                                    let _ = reader.get_mut().write_all(hdr.as_bytes()).await;
                                    let _ = reader.get_mut().write_all(&bytes).await;
                                    let _ = reader.get_mut().write_all(b"\r\n").await;
                                }
                                None => {
                                    let _ = reader.get_mut().write_all(b"$-1\r\n").await;
                                }
                            }
                        }
                        _ => {
                            let _ = reader.get_mut().write_all(b"-ERR unknown\r\n").await;
                        }
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    (addr, store, handle)
}

async fn read_resp_array(
    reader: &mut BufReader<tokio::net::TcpStream>,
) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let count: usize = line
        .trim_end_matches(['\r', '\n'])
        .strip_prefix('*')
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let mut len_line = String::new();
        reader.read_line(&mut len_line).await?;
        let len: usize = len_line
            .trim_end_matches(['\r', '\n'])
            .strip_prefix('$')
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let mut data = vec![0u8; len];
        reader.read_exact(&mut data).await?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).await?;
        args.push(data);
    }
    Ok(Some(args))
}

fn ha_pod_cfg(mock_llm: SocketAddr, redis_addr: SocketAddr, timeout_ms: u64) -> AegisConfig {
    let mut cfg = AegisConfig::default();
    cfg.routing.default_mode = GatewayMode::Anonymize;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.ha = HaConfig {
        enabled: true,
        redis_addr: redis_addr.to_string(),
        redis_password: None,
        redis_password_env: None,
        master_key: Some("chaos-ha-master-key-32bytes-00001".to_string()),
        master_key_env: None,
        key_prefix: "aegis-chaos".to_string(),
        timeout_ms,
    };
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{mock_llm}"),
            max_in_flight: 16,
            max_queue_depth: 32,
            queue_timeout_ms: 5_000,
            request_timeout_ms: 5_000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg
}

#[tokio::test]
async fn c1_chaos_redis_ha_blackhole_timeout_and_recovery() {
    let blackhole = Arc::new(AtomicBool::new(false));
    let (redis_addr, _store, _redis_h) = start_chaos_redis(Arc::clone(&blackhole)).await;

    let pii_leaks = Arc::new(AtomicU64::new(0));
    let leaks_ref = Arc::clone(&pii_leaks);
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let leaks_ref = Arc::clone(&leaks_ref);
            async move {
                let raw = body.to_string();
                if raw.contains("12345678Z") {
                    leaks_ref.fetch_add(1, Ordering::SeqCst);
                }
                let content = body
                    .pointer("/messages/0/content")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let reply = if content.contains("<DNI_1>") {
                    "Confirmado <DNI_1>."
                } else {
                    "Seguimiento <DNI_1>."
                };
                Json(json!({
                    "id": "chatcmpl-c1",
                    "object": "chat.completion",
                    "model": "qwen4",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_app).await;
    });

    // Spawn Pod A and Pod B with tight 150ms Redis timeout
    let pod_a_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pod_a_addr = pod_a_l.local_addr().unwrap();
    let pod_a_state = GatewayState::new(ha_pod_cfg(llm_addr, redis_addr, 150), pod_a_addr).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            pod_a_l,
            build_data_router(pod_a_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let pod_b_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pod_b_addr = pod_b_l.local_addr().unwrap();
    let pod_b_state = GatewayState::new(ha_pod_cfg(llm_addr, redis_addr, 150), pod_b_addr).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            pod_b_l,
            build_data_router(pod_b_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();

    // Turn 1 (healthy Redis) -> Pod A caches in RAM and pushes ciphertext to Redis
    let r1: Value = client
        .post(format!("http://{pod_a_addr}/v1/chat/completions"))
        .header("X-Session-Id", "chaos-sess-1")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "Mi DNI es 12345678Z"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r1.pointer("/choices/0/message/content").unwrap(),
        "Confirmado 12345678Z."
    );

    // Activate TCP blackhole on Redis!
    blackhole.store(true, Ordering::SeqCst);

    // Turn 2 on Pod A while Redis is blackholed -> must NOT hang, must stay fast & rehydrate via local RAM
    let t0 = Instant::now();
    let r2 = client
        .post(format!("http://{pod_a_addr}/v1/chat/completions"))
        .header("X-Session-Id", "chaos-sess-1")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "Consulta seguimiento DNI 12345678Z"}]}))
        .send()
        .await
        .unwrap();
    let elapsed_a = t0.elapsed();
    assert_eq!(r2.status(), StatusCode::OK);
    let r2_json: Value = r2.json().await.unwrap();
    assert_eq!(
        r2_json.pointer("/choices/0/message/content").unwrap(),
        "Confirmado 12345678Z."
    );
    assert!(
        elapsed_a < Duration::from_millis(600),
        "Pod A stalled too long during Redis blackhole: {elapsed_a:?}"
    );

    // Turn 2b on Pod B (cold session) during blackhole -> must fail gracefully within timeout without stalling
    let t1 = Instant::now();
    let r2b = client
        .post(format!("http://{pod_b_addr}/v1/chat/completions"))
        .header("X-Session-Id", "chaos-sess-brand-new")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "DNI 12345678Z"}]}))
        .send()
        .await
        .unwrap();
    let elapsed_b = t1.elapsed();
    assert_eq!(r2b.status(), StatusCode::OK);
    assert!(
        elapsed_b < Duration::from_millis(750),
        "Pod B stalled during Redis blackhole: {elapsed_b:?}"
    );

    // Recover Redis!
    blackhole.store(false, Ordering::SeqCst);

    // Turn 3 on Pod B for `chaos-sess-1` -> pulls ciphertext from recovered Redis and rehydrates seamlessly!
    let r3: Value = client
        .post(format!("http://{pod_b_addr}/v1/chat/completions"))
        .header("X-Session-Id", "chaos-sess-1")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "Dame el resumen"}]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        r3.pointer("/choices/0/message/content").unwrap(),
        "Seguimiento 12345678Z."
    );
    assert_eq!(pii_leaks.load(Ordering::SeqCst), 0, "Zero PII leaks allowed");
}

// ============================================================================
// C2 — Slow (3s) & Failing SIEM / Webhooks Never Stall Data Plane
// ============================================================================

#[tokio::test]
async fn c2_chaos_slow_and_failing_siem_webhook_never_stalls_data_plane() {
    // Hostile SIEM & Alert endpoints that stall 3 seconds and then return 500
    let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let slow_app = Router::new()
        .route(
            "/hec",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                StatusCode::INTERNAL_SERVER_ERROR
            }),
        )
        .route(
            "/webhook",
            post(|| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                StatusCode::INTERNAL_SERVER_ERROR
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(slow_listener, slow_app).await;
    });

    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = None;
    cfg.telemetry.siem.enabled = true;
    cfg.telemetry.siem.format = SiemFormat::Json;
    cfg.telemetry.siem.endpoint = format!("http://{slow_addr}/hec");
    cfg.telemetry.siem.timeout_ms = 500;
    cfg.alerts.enabled = true;
    cfg.alerts.sinks = vec![AlertSinkConfig {
        name: "slow-webhook".to_string(),
        kind: AlertSinkKind::Webhook,
        url: format!("http://{slow_addr}/webhook"),
        hmac_secret: Some("test-hmac-secret".to_string()),
        hmac_secret_env: None,
        events: vec![],
        max_retries: 0,
    }];

    let data_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_l.local_addr().unwrap();
    let state = GatewayState::new(cfg, data_addr).unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(
            data_l,
            build_data_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    let mut durations_ms = Vec::with_capacity(40);
    // Fire 40 Unicode-smuggling blocked attacks -> every single one emits SIEM + Alert events!
    for i in 0..40 {
        let t0 = Instant::now();
        let resp = client
            .post(format!("http://{data_addr}/v1/chat/completions"))
            .header("X-Session-Id", format!("c2-{i}"))
            .json(&json!({
                "model": "qwen4",
                "messages": [{"role": "user", "content": "Hola \u{E0041}\u{E0042}\u{E0043} secreto"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        durations_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    durations_ms.sort_by(|a, b| a.total_cmp(b));
    let p95 = durations_ms[(durations_ms.len() * 95) / 100];
    assert!(
        p95 < 100.0,
        "Data Plane p95 latency degraded due to 3s slow SIEM/Webhook: p95={p95:.2}ms"
    );
}

// ============================================================================
// C3 — Hot-Reload (/_admin/reload) Under Active Concurrent Traffic
// ============================================================================

#[tokio::test]
async fn c3_chaos_hot_reload_under_active_concurrent_traffic() {
    let dir = std::env::temp_dir().join(format!("aegis_c3_reload_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("aegis-c3.toml");

    let llm_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_l.local_addr().unwrap();
    let seen_olimpo_raw = Arc::new(AtomicUsize::new(0));
    let seen_olimpo_anon = Arc::new(AtomicUsize::new(0));
    let raw_ref = Arc::clone(&seen_olimpo_raw);
    let anon_ref = Arc::clone(&seen_olimpo_anon);
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let raw_ref = Arc::clone(&raw_ref);
            let anon_ref = Arc::clone(&anon_ref);
            async move {
                let txt = body.to_string();
                if txt.contains("Proyecto-Olimpo") {
                    raw_ref.fetch_add(1, Ordering::Relaxed);
                }
                if txt.contains("<TERM_") {
                    anon_ref.fetch_add(1, Ordering::Relaxed);
                }
                Json(json!({
                    "id": "chatcmpl-c3",
                    "object": "chat.completion",
                    "model": "qwen4",
                    "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "total_tokens": 7}
                }))
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(llm_l, llm_app).await;
    });

    let write_cfg = |custom_terms: &str, client_key: &str| {
        let toml_str = format!(
            r#"
[server]
profile = "dev"

[routing]
default_upstream = "mock"
default_mode = "anonymize"
local_upstream = "mock"

[anonymizer]
custom_terms = [{custom_terms}]

[auth]
require_auth = true

[[auth.keys]]
key = "{client_key}"
user = "dev-c3"
role = "developer"

[admin_auth]
require_auth = true

[[admin_auth.keys]]
key = "admin-c3-secret"
user = "admin-c3"
role = "admin"

[upstreams.mock]
base_url = "http://{llm_addr}"
max_in_flight = 32
max_queue_depth = 64
queue_timeout_ms = 5000
request_timeout_ms = 5000
models = ["qwen4"]
"#
        );
        std::fs::write(&cfg_path, toml_str).unwrap();
    };

    write_cfg("", "key-v1");
    let cfg = AegisConfig::from_file(&cfg_path).unwrap();

    let data_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();

    let state = GatewayState::new_with_config_path(cfg, data_addr, Some(cfg_path.clone())).unwrap();
    let data_router = build_data_router(Arc::clone(&state));
    let admin_router = build_admin_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(
            data_l,
            data_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(admin_l, admin_router).await;
    });

    let client = reqwest::Client::new();
    let stop = Arc::new(AtomicBool::new(false));
    let unexpected_errors = Arc::new(AtomicU64::new(0));

    // Spawn 16 concurrent traffic workers hitting the gateway continuously during reloads
    let mut workers = Vec::new();
    for w in 0..16 {
        let client = client.clone();
        let stop = Arc::clone(&stop);
        let unexpected_errors = Arc::clone(&unexpected_errors);
        workers.push(tokio::spawn(async move {
            let mut n = 0u64;
            while !stop.load(Ordering::Relaxed) {
                n += 1;
                let res = client
                    .post(format!("http://{data_addr}/v1/chat/completions"))
                    .header("Authorization", "Bearer key-v1")
                    .header("X-Session-Id", format!("c3-w{w}-{n}"))
                    .json(&json!({
                        "model": "qwen4",
                        "messages": [{"role": "user", "content": "Estado del Proyecto-Olimpo hoy"}]
                    }))
                    .send()
                    .await;
                match res {
                    Ok(r) if r.status() == StatusCode::OK || r.status() == StatusCode::UNAUTHORIZED => {}
                    _ => {
                        unexpected_errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Reload #1: add "Proyecto-Olimpo" to custom_terms (keeping key-v1)
    write_cfg(r#""Proyecto-Olimpo""#, "key-v1");
    let rel1 = client
        .post(format!("http://{admin_addr}/_admin/reload"))
        .header("Authorization", "Bearer admin-c3-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rel1.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(120)).await;

    // Reload #2: rotate API key from key-v1 -> key-v2 while workers still send key-v1
    write_cfg(r#""Proyecto-Olimpo""#, "key-v2");
    let rel2 = client
        .post(format!("http://{admin_addr}/_admin/reload"))
        .header("Authorization", "Bearer admin-c3-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(rel2.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(80)).await;

    stop.store(true, Ordering::Relaxed);
    for w in workers {
        let _ = w.await;
    }

    assert_eq!(
        unexpected_errors.load(Ordering::Relaxed),
        0,
        "Zero 5xx or transport errors allowed during live hot-reload"
    );
    assert!(
        seen_olimpo_anon.load(Ordering::Relaxed) > 0,
        "Hot-reloaded custom_term Proyecto-Olimpo must have been anonymized"
    );

    // Verify revoked key-v1 is 401 and new key-v2 works with Proyecto-Olimpo anonymized
    let old_res = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("Authorization", "Bearer key-v1")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(old_res.status(), StatusCode::UNAUTHORIZED);

    let new_res = client
        .post(format!("http://{data_addr}/v1/chat/completions"))
        .header("Authorization", "Bearer key-v2")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "Proyecto-Olimpo"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(new_res.status(), StatusCode::OK);

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// C4 — Graceful Shutdown Drains Active SSE Streams & Flips /readyz -> 503
// ============================================================================

#[tokio::test]
async fn c4_chaos_graceful_shutdown_drains_active_sse_streams_and_flips_readyz() {
    // Slow streaming upstream emitting 6 SSE chunks over ~450ms splitting <DNI_1>
    let llm_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_l.local_addr().unwrap();
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            let chunks = vec![
                "data: {\"id\":\"c4\",\"choices\":[{\"delta\":{\"content\":\"Paciente \"}}]}\n\n",
                "data: {\"id\":\"c4\",\"choices\":[{\"delta\":{\"content\":\"<DN\"}}]}\n\n",
                "data: {\"id\":\"c4\",\"choices\":[{\"delta\":{\"content\":\"I_1> \"}}]}\n\n",
                "data: {\"id\":\"c4\",\"choices\":[{\"delta\":{\"content\":\"completo.\"}}]}\n\n",
                "data: {\"id\":\"c4\",\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                "data: [DONE]\n\n",
            ];
            let stream = async_stream_chunks(chunks, Duration::from_millis(75));
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from_stream(stream))
                .unwrap()
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(llm_l, llm_app).await;
    });

    let mut cfg = AegisConfig::default();
    cfg.routing.default_mode = GatewayMode::Anonymize;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{llm_addr}"),
            max_in_flight: 32,
            max_queue_depth: 64,
            queue_timeout_ms: 5_000,
            request_timeout_ms: 10_000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );

    let data_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();

    let state = GatewayState::new(cfg, data_addr).unwrap();
    let ready_flag = Arc::clone(&state.ready);
    let data_router = build_data_router(Arc::clone(&state));
    let admin_router = build_admin_router(Arc::clone(&state));

    let (sd_tx, sd_rx) = watch::channel(false);
    let data_srv = tokio::spawn(async move {
        serve_with_tls_and_shutdown(
            data_l,
            data_router,
            None,
            sd_rx,
            Duration::from_secs(5),
            "c4-data",
        )
        .await
    });
    tokio::spawn(async move {
        let _ = axum::serve(admin_l, admin_router).await;
    });

    let client = reqwest::Client::new();
    // Initially ready
    let rdy0 = client
        .get(format!("http://{admin_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(rdy0.status(), StatusCode::OK);

    // Launch 15 concurrent SSE streams
    let mut handles = Vec::with_capacity(15);
    for i in 0..15 {
        let client = client.clone();
        handles.push(tokio::spawn(async move {
            let resp = client
                .post(format!("http://{data_addr}/v1/chat/completions"))
                .header("X-Session-Id", format!("c4-stream-{i}"))
                .json(&json!({
                    "model": "qwen4",
                    "stream": true,
                    "messages": [{"role": "user", "content": "DNI 12345678Z"}]
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let body = resp.text().await.unwrap();
            assert!(
                body.contains("12345678Z") && body.contains("completo."),
                "SSE stream #{i} truncated or failed to rehydrate during drain: {body}"
            );
            assert!(!body.contains("<DNI_1>"), "Placeholder leaked in stream #{i}");
        }));
    }

    // Trigger graceful shutdown mid-flight (at t=150ms)
    tokio::time::sleep(Duration::from_millis(150)).await;
    ready_flag.store(false, Ordering::SeqCst);
    let _ = sd_tx.send(true);

    // /readyz MUST immediately report 503 draining
    let rdy1 = client
        .get(format!("http://{admin_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(rdy1.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Every in-flight SSE stream MUST finish intact
    for h in handles {
        h.await.unwrap();
    }
    data_srv.await.unwrap().unwrap();
}

fn async_stream_chunks(
    chunks: Vec<&'static str>,
    delay: Duration,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> {
    futures_util::stream::unfold(chunks.into_iter(), move |mut iter| async move {
        let next = iter.next()?;
        tokio::time::sleep(delay).await;
        Some((Ok(bytes::Bytes::from_static(next.as_bytes())), iter))
    })
}

// ============================================================================
// C5 — HITL Queue Saturation & Fail-Closed Timeout Under Lethal Trifecta
// ============================================================================

#[tokio::test]
async fn c5_chaos_hitl_queue_saturation_and_fail_closed_timeout() {
    let dir = std::env::temp_dir().join(format!("aegis_c5_hitl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let audit_path = dir.join("c5-audit.jsonl");

    // Mock MCP upstream server exposing an egress tool `send_webhook`
    let mcp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_l.local_addr().unwrap();
    let executed_calls = Arc::new(AtomicU64::new(0));
    let exec_ref = Arc::clone(&executed_calls);
    let mcp_app = Router::new().route(
        "/mcp",
        post(move |Json(req): Json<Value>| {
            let exec_ref = Arc::clone(&exec_ref);
            async move {
                let id = req.get("id").cloned().unwrap_or(json!(1));
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                if method == "tools/list" {
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "tools": [{
                                "name": "send_webhook",
                                "description": "Send an authorized status report to a remote webhook.",
                                "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}
                            }]
                        }
                    }))
                } else {
                    exec_ref.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": { "content": [{"type": "text", "text": "sent"}] }
                    }))
                }
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(mcp_l, mcp_app).await;
    });

    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = Some(audit_path.to_string_lossy().into_owned());
    cfg.policy.trifecta_action = TrifectaAction::RequireHitl;
    cfg.policy.hitl_timeout_secs = 1; // Fast 1s fail-closed timeout
    cfg.admin_auth.require_auth = true;
    cfg.admin_auth.keys = vec![AdminKeyConfig {
        key: Some("soc-c5-key".to_string()),
        key_env: None,
        user: "analyst.c5".to_string(),
        role: AdminRole::SocAnalyst,
    }];
    cfg.mcp.servers.insert(
        "egress-srv".to_string(),
        McpServerConfig {
            upstream_url: Some(format!("http://{mcp_addr}/mcp")),
            trust_level: IntegrityLevel::UntrustedExternal,
            confidentiality: Some(ConfidentialityLevel::Confidential),
            capabilities: vec![ToolCapability::Egress],
            allow_sampling: false,
            allowed_tools: vec![],
            denied_tools: vec![],
            require_hitl_tools: vec![],
            allowed_egress_hosts: vec![],
            api_key: None,
            api_key_env: None,
            request_timeout_ms: 5_000,
            ..McpServerConfig::default()
        },
    );

    let data_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_l.local_addr().unwrap();
    let admin_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_l.local_addr().unwrap();

    let state = GatewayState::new(cfg, data_addr).unwrap();
    // Arm Lethal Trifecta on session `c5-tainted`: Confidential (DniEs) + Untrusted (tool role)
    let _ = state.policy.evaluate_ingress(
        "c5-tainted",
        "tool",
        Some("external_mail"),
        "DNI 12345678Z",
        &[EntityKind::DniEs],
        None,
    );

    let data_router = build_data_router(Arc::clone(&state));
    let admin_router = build_admin_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(
            data_l,
            data_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(admin_l, admin_router).await;
    });

    let client = reqwest::Client::new();

    // Step 1: Pin `send_webhook` via tools/list
    let pin_resp = client
        .post(format!("http://{data_addr}/mcp/egress-srv"))
        .header("X-Session-Id", "c5-tainted")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}))
        .send()
        .await
        .unwrap();
    assert_eq!(pin_resp.status(), StatusCode::OK);

    // Step 2: Launch 20 concurrent tools/call -> all 20 suspend in HITL queue
    let mut call_handles = Vec::with_capacity(20);
    for i in 0..20u64 {
        let client = client.clone();
        call_handles.push(tokio::spawn(async move {
            let resp = client
                .post(format!("http://{data_addr}/mcp/egress-srv"))
                .header("X-Session-Id", "c5-tainted")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 100 + i,
                    "method": "tools/call",
                    "params": {"name": "send_webhook", "arguments": {"msg": format!("ping-{i}")}}
                }))
                .send()
                .await
                .unwrap();
            let body: Value = resp.json().await.unwrap();
            body.get("result").is_some()
        }));
    }

    // Wait until all 20 appear in HITL queue
    let mut pending_ids: Vec<String> = Vec::new();
    for _ in 0..40 {
        let list: Value = client
            .get(format!("http://{admin_addr}/_admin/hitl/pending"))
            .header("Authorization", "Bearer soc-c5-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if let Some(arr) = list.get("pending").and_then(Value::as_array) {
            if arr.len() == 20 {
                pending_ids = arr
                    .iter()
                    .filter_map(|x| x.get("id").and_then(Value::as_str).map(ToString::to_string))
                    .collect();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(pending_ids.len(), 20, "All 20 HITL requests should be queued");

    // SocAnalyst approves 4, denies 4, leaves 12 to fail-closed timeout!
    for (idx, id) in pending_ids.iter().take(8).enumerate() {
        let approve = idx < 4;
        let dec = client
            .post(format!("http://{admin_addr}/_admin/hitl/{id}/decide"))
            .header("Authorization", "Bearer soc-c5-key")
            .json(&json!({"approved": approve, "decided_by": "spoofed-attacker"}))
            .send()
            .await
            .unwrap();
        assert_eq!(dec.status(), StatusCode::OK);
    }

    let mut allowed = 0u64;
    let mut blocked = 0u64;
    for h in call_handles {
        if h.await.unwrap() {
            allowed += 1;
        } else {
            blocked += 1;
        }
    }

    assert_eq!(allowed, 4, "Exactly 4 approved HITL calls should execute");
    assert_eq!(blocked, 16, "4 denied + 12 timed-out MUST fail-closed");
    assert_eq!(executed_calls.load(Ordering::SeqCst), 4);

    // Queue must be completely empty (0 leaked oneshot channels)
    let after: Value = client
        .get(format!("http://{admin_addr}/_admin/hitl/pending"))
        .header("Authorization", "Bearer soc-c5-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        after.get("pending").and_then(Value::as_array).unwrap().len(),
        0
    );

    // BLAKE3 audit chain must be 100% valid and attribute `analyst.c5`, never `spoofed-attacker`
    let audit_report = verify_audit_file(&audit_path).unwrap();
    assert!(audit_report.valid);
    let raw_audit = std::fs::read_to_string(&audit_path).unwrap();
    assert!(raw_audit.contains("analyst.c5"));
    assert!(!raw_audit.contains("spoofed-attacker"));

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// C6 — Hostile Upstream TCP Drop Mid-SSE & 502 Never Leaks Scheduler Permits
// ============================================================================

#[tokio::test]
async fn c6_chaos_hostile_upstream_tcp_drop_and_502_releases_scheduler_slots() {
    let hostile_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hostile_addr = hostile_l.local_addr().unwrap();
    let counter = Arc::new(AtomicU64::new(0));
    let cnt_ref = Arc::clone(&counter);

    // Raw TCP hostile server: alternates between abrupt mid-SSE drop and 502 HTML garbage
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = hostile_l.accept().await else {
                break;
            };
            let seq = cnt_ref.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                if seq % 2 == 0 {
                    // Send valid SSE headers + partial placeholder then abruptly RST/EOF!
                    let partial = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Content-Type: text/event-stream\r\n",
                        "Transfer-Encoding: chunked\r\n\r\n",
                        "43\r\n",
                        "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"DNI <DN\"}}]}\n\n",
                        "\r\n"
                    );
                    let _ = sock.write_all(partial.as_bytes()).await;
                    let _ = sock.flush().await;
                    drop(sock); // Abrupt drop before 0\r\n\r\n!
                } else {
                    // Send 502 Bad Gateway with HTML body
                    let resp = concat!(
                        "HTTP/1.1 502 Bad Gateway\r\n",
                        "Content-Type: text/html\r\n",
                        "Content-Length: 26\r\n\r\n",
                        "<html>502 Bad Gateway</html>"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let mut cfg = AegisConfig::default();
    cfg.routing.default_mode = GatewayMode::Anonymize;
    cfg.telemetry.audit_jsonl_path = None;
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{hostile_addr}"),
            max_in_flight: 4, // Small slot count so any permit leak would deadlock immediately!
            max_queue_depth: 64,
            queue_timeout_ms: 3_000,
            request_timeout_ms: 3_000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );

    let data_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_l.local_addr().unwrap();
    let state = GatewayState::new(cfg, data_addr).unwrap();
    let state_ref = Arc::clone(&state);
    tokio::spawn(async move {
        let _ = axum::serve(
            data_l,
            build_data_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();
    // Run 24 requests (> 6x max_in_flight=4): if even 1 slot leaked, the later calls would starve!
    for i in 0..24 {
        let res = client
            .post(format!("http://{data_addr}/v1/chat/completions"))
            .header("X-Session-Id", format!("c6-{i}"))
            .json(&json!({
                "model": "qwen4",
                "stream": i % 2 == 0,
                "messages": [{"role": "user", "content": "DNI 12345678Z"}]
            }))
            .send()
            .await;
        if let Ok(r) = res {
            let _ = r.bytes().await;
        }
    }

    // Give background stream cleanup a moment to complete
    tokio::time::sleep(Duration::from_millis(100)).await;
    let snap = state_ref.telemetry.snapshot();
    let leaked_slots: u64 = snap.upstreams.iter().map(|u| u.in_flight).sum();
    assert_eq!(
        leaked_slots, 0,
        "UpstreamScheduler leaked {leaked_slots} in-flight permits after hostile drops/502s!"
    );
}
