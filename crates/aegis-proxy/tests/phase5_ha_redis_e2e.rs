use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aegis_core::{AegisConfig, GatewayMode, HaConfig, UpstreamConfig};
use aegis_proxy::{GatewayState, build_data_router};
use axum::routing::post;
use axum::{Json, Router};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// Minimal binary-safe in-memory RESP2 mock Redis server (supports AUTH, SETEX, GET)
/// so we can test true multi-replica HA synchronization without requiring external Redis.
async fn start_mock_redis(
    required_password: Option<String>,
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
            let req_pwd = required_password.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(socket);
                let mut authed = req_pwd.is_none();
                loop {
                    let Ok(Some(args)) = read_resp_array(&mut reader).await else {
                        break;
                    };
                    if args.is_empty() {
                        continue;
                    }
                    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                    match cmd.as_str() {
                        "AUTH" => {
                            let supplied = args
                                .get(1)
                                .map(|b| String::from_utf8_lossy(b).to_string())
                                .unwrap_or_default();
                            if req_pwd.as_deref() == Some(supplied.as_str()) {
                                authed = true;
                                let _ = reader.get_mut().write_all(b"+OK\r\n").await;
                            } else {
                                let _ = reader.get_mut().write_all(b"-ERR invalid password\r\n").await;
                            }
                        }
                        "SETEX" if authed && args.len() >= 4 => {
                            let key = String::from_utf8_lossy(&args[1]).to_string();
                            let val = args[3].clone();
                            st.lock().unwrap().insert(key, val);
                            let _ = reader.get_mut().write_all(b"+OK\r\n").await;
                        }
                        "GET" if authed && args.len() >= 2 => {
                            let key = String::from_utf8_lossy(&args[1]).to_string();
                            let maybe = st.lock().unwrap().get(&key).cloned();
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
                            let _ = reader.get_mut().write_all(b"-ERR unauthorized or unknown\r\n").await;
                        }
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    (addr, store, handle)
}

async fn read_resp_array(reader: &mut BufReader<tokio::net::TcpStream>) -> anyhow::Result<Option<Vec<Vec<u8>>>> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let count: usize = trimmed.strip_prefix('*').unwrap_or("0").parse().unwrap_or(0);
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

fn build_replica_config(mock_llm: SocketAddr, redis_addr: SocketAddr, master_key: &str) -> AegisConfig {
    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = None;
    cfg.routing.default_mode = GatewayMode::Anonymize;
    cfg.ha = HaConfig {
        enabled: true,
        redis_addr: redis_addr.to_string(),
        redis_password: Some("redis_cluster_pwd".to_string()),
        redis_password_env: None,
        master_key: Some(master_key.to_string()),
        master_key_env: None,
        key_prefix: "aegis:test".to_string(),
        timeout_ms: 1000,
    };
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{mock_llm}"),
            max_in_flight: 4,
            max_queue_depth: 16,
            queue_timeout_ms: 5000,
            request_timeout_ms: 10000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg.validate().expect("valid HA config");
    cfg
}

#[tokio::test]
async fn e2e_multi_replica_ha_redis_client_side_xchacha20_zero_plaintext_pii() {
    let (redis_addr, redis_store, redis_srv) =
        start_mock_redis(Some("redis_cluster_pwd".to_string())).await;

    // Mock LLM echoes back whatever placeholder it receives (simulating turn 1 & turn 2)
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_addr = llm_listener.local_addr().unwrap();
    let llm_app = Router::new().route(
        "/v1/chat/completions",
        post(|Json(body): Json<Value>| async move {
            let prompt = body["messages"][0]["content"]
                .as_str()
                .unwrap_or("")
                .to_string();
            Json(json!({
                "id": "chatcmpl-ha",
                "object": "chat.completion",
                "model": "qwen4",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": format!("Confirmado para {prompt}")},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}
            }))
        }),
    );
    let llm_srv = tokio::spawn(async move {
        let _ = axum::serve(llm_listener, llm_app).await;
    });

    // Launch TWO completely independent replicas (Pod A and Pod B) sharing the same cluster master key!
    let shared_key = "cluster_master_key_super_secret_256bit";
    let pod_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pod_a_addr = pod_a_listener.local_addr().unwrap();
    let pod_a_state =
        GatewayState::new(build_replica_config(llm_addr, redis_addr, shared_key), pod_a_addr)
            .unwrap();
    let pod_a_srv = tokio::spawn(async move {
        let app = build_data_router(pod_a_state).into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(pod_a_listener, app).await;
    });

    let pod_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pod_b_addr = pod_b_listener.local_addr().unwrap();
    let pod_b_state =
        GatewayState::new(build_replica_config(llm_addr, redis_addr, shared_key), pod_b_addr)
            .unwrap();
    let pod_b_state_ref = Arc::clone(&pod_b_state);
    let pod_b_srv = tokio::spawn(async move {
        let app = build_data_router(pod_b_state).into_make_service_with_connect_info::<SocketAddr>();
        let _ = axum::serve(pod_b_listener, app).await;
    });

    let client = reqwest::Client::new();
    let session_id = "ha-multi-pod-session-99";

    // Turn 1 hits Pod A with sensitive DNI
    let r1 = client
        .post(format!("http://{pod_a_addr}/v1/chat/completions"))
        .header("X-Session-Id", session_id)
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "Paciente DNI 12345678Z"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    let b1: Value = r1.json().await.unwrap();
    assert!(b1["choices"][0]["message"]["content"].as_str().unwrap().contains("12345678Z"));

    // Inspect RAW Redis store: MUST contain ciphertext, ZERO plaintext DNI, ZERO plaintext session ID!
    {
        let raw_map = redis_store.lock().unwrap();
        assert_eq!(raw_map.len(), 1, "Pod A should push 1 encrypted session blob to Redis");
        for (k, v) in raw_map.iter() {
            assert!(!k.contains(session_id), "Redis key must hash session_id with BLAKE3");
            let as_lossy = String::from_utf8_lossy(v);
            assert!(
                !as_lossy.contains("12345678Z"),
                "Redis MUST NEVER contain plaintext PII!"
            );
            assert!(
                !as_lossy.contains("<DNI_1>"),
                "Redis MUST NOT contain plaintext placeholders!"
            );
            assert!(v.len() > 24 + 16, "Must contain 24-byte XNonce + AEAD ciphertext + tag");
        }
    }

    // Turn 2 hits Pod B (whose local RAM vault is completely empty!) referencing `<DNI_1>`
    assert!(!pod_b_state_ref.vault.has_session(session_id));
    let r2 = client
        .post(format!("http://{pod_b_addr}/v1/chat/completions"))
        .header("X-Session-Id", session_id)
        .json(&json!({
            "model": "qwen4",
            "messages": [{"role": "user", "content": "Repite el identificador <DNI_1>"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    let b2: Value = r2.json().await.unwrap();
    let content2 = b2["choices"][0]["message"]["content"].as_str().unwrap();
    assert!(
        content2.contains("12345678Z"),
        "Pod B must decrypt XChaCha20-Poly1305 blob from Redis and rehydrate <DNI_1>: {content2}"
    );

    // Verify a rogue Pod C with a WRONG master_key CANNOT decrypt the Redis ciphertext!
    let rogue_cfg = build_replica_config(llm_addr, redis_addr, "wrong_master_key");
    let rogue_vault = aegis_vault::VaultStore::new_with_shared_key(
        &rogue_cfg.anonymizer,
        Some("wrong_master_key"),
    );
    let raw_blob = redis_store.lock().unwrap().values().next().unwrap().clone();
    assert!(
        rogue_vault.import_session_ciphertext(session_id, &raw_blob).is_err(),
        "Wrong cluster master key MUST fail Poly1305 AEAD authentication!"
    );

    pod_a_srv.abort();
    pod_b_srv.abort();
    llm_srv.abort();
    redis_srv.abort();
}
