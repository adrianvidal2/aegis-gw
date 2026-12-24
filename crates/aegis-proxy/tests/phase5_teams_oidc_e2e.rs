use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aegis_core::{
    AdminRole, AegisConfig, AuthKeyConfig, GatewayMode, OidcConfig, Priority, TeamPolicyConfig,
    UpstreamConfig,
};
use aegis_proxy::{GatewayState, build_admin_router, build_data_router};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct TestOidcIdp {
    jwks_url: String,
    pkcs8_der: Vec<u8>,
    kid: String,
    srv: tokio::task::JoinHandle<()>,
}

impl TestOidcIdp {
    async fn start() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            pkcs8.as_ref(),
            &rng,
        )
        .unwrap();
        // Uncompressed P-256 point: 0x04 || X (32 bytes) || Y (32 bytes)
        let pub_bytes = pair.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        let kid = "aegis-test-ec-k1".to_string();

        let jwks_doc = json!({
            "keys": [{
                "kid": kid,
                "kty": "EC",
                "crv": "P-256",
                "alg": "ES256",
                "use": "sig",
                "x": x,
                "y": y
            }]
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route(
            "/jwks.json",
            get(move || {
                let doc = jwks_doc.clone();
                async move { Json(doc) }
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            jwks_url: format!("http://{addr}/jwks.json"),
            pkcs8_der: pkcs8.as_ref().to_vec(),
            kid,
            srv,
        }
    }

    fn sign_jwt(&self, claims: Value) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.kid.clone());
        let key = EncodingKey::from_ec_der(&self.pkcs8_der);
        encode(&header, &claims, &key).expect("encode ES256 JWT")
    }
}

impl Drop for TestOidcIdp {
    fn drop(&mut self) {
        self.srv.abort();
    }
}

#[tokio::test]
async fn e2e_oidc_jwks_and_per_team_policies_with_unlimited_and_finite_budgets() {
    let idp = TestOidcIdp::start().await;

    // Mock LLM upstream that captures prompts received & emits tool_calls when asked
    let seen_prompts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ref = Arc::clone(&seen_prompts);

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        post(move |Json(body): Json<Value>| {
            let seen_ref = Arc::clone(&seen_ref);
            async move {
                let prompt = body["messages"][0]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                seen_ref.lock().unwrap().push(prompt.clone());

                if prompt.contains("TRIGGER_SHELL") {
                    return Json(json!({
                        "id": "chatcmpl-tool-1",
                        "object": "chat.completion",
                        "model": "qwen4",
                        "choices": [{
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "shell_exec",
                                        "arguments": "{\"cmd\":\"id\"}"
                                    }
                                }]
                            },
                            "finish_reason": "tool_calls"
                        }],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20}
                    }));
                }

                Json(json!({
                    "id": "chatcmpl-ok",
                    "object": "chat.completion",
                    "model": "qwen4",
                    "choices": [{
                        "index": 0,
                        "message": {"role": "assistant", "content": format!("Echo: {prompt}")},
                        "finish_reason": "stop"
                    }],
                    "usage": {"prompt_tokens": 60, "completion_tokens": 60, "total_tokens": 120}
                }))
            }
        }),
    );
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    // Configure Aegis-GW with OIDC JWKS + per-team policies (clinical=unlimited, contractors=100 tokens)
    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = None;
    cfg.routing.default_mode = GatewayMode::Passthrough;
    cfg.auth.require_auth = true;
    cfg.auth.keys.push(AuthKeyConfig {
        key: "contractor_api_key".to_string(),
        key_env: None,
        user: "ext.carlos".to_string(),
        team: Some("contractors".to_string()),
        role: "contractor".to_string(),
        default_priority: Priority::Normal,
        max_tokens_cap: None,
        rpm_limit: None,
    });
    let mut role_map = BTreeMap::new();
    role_map.insert("Aegis.SOC".to_string(), AdminRole::SocAnalyst);
    role_map.insert("Aegis.Admin".to_string(), AdminRole::Admin);
    cfg.auth.oidc = OidcConfig {
        enabled: true,
        issuer: "https://idp.aegis.local".to_string(),
        audience: "api://aegis-gw".to_string(),
        jwks_uri: idp.jwks_url.clone(),
        jwks_refresh_secs: 300,
        user_claim: "preferred_username".to_string(),
        team_claim: "department".to_string(),
        roles_claim: "roles".to_string(),
        admin_role_map: role_map,
    };
    cfg.admin_auth.require_auth = true;

    // Team 1: clinical -> force_mode = anonymize, UNLIMITED budget (`None`)
    cfg.policy.teams.insert(
        "clinical".to_string(),
        TeamPolicyConfig {
            force_mode: Some(GatewayMode::Anonymize),
            local_only_entities: vec![],
            allowed_models: vec![],
            denied_tools: vec![],
            trifecta_action: None,
            daily_token_budget: None, // Unlimited!
            dlp: None,
            security_audit_mode: false,
        },
    );
    // Team 2: contractors -> allowed_models = ["qwen4"], denied_tools = ["shell_exec"], budget = 100 tokens
    cfg.policy.teams.insert(
        "contractors".to_string(),
        TeamPolicyConfig {
            force_mode: Some(GatewayMode::Anonymize),
            local_only_entities: vec![],
            allowed_models: vec!["qwen4".to_string()],
            denied_tools: vec!["shell_exec".to_string()],
            trifecta_action: None,
            daily_token_budget: Some(100),
            dlp: None,
            security_audit_mode: false,
        },
    );

    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{mock_addr}"),
            max_in_flight: 4,
            max_queue_depth: 16,
            queue_timeout_ms: 5000,
            request_timeout_ms: 10000,
            models: vec!["qwen4".to_string(), "gpt-cloud".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg.validate().expect("valid stage 5.3 config");

    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_listener.local_addr().unwrap();

    let state = GatewayState::new(cfg, data_addr).unwrap();
    let data_app = build_data_router(Arc::clone(&state))
        .into_make_service_with_connect_info::<SocketAddr>();
    let admin_app = build_admin_router(Arc::clone(&state));
    let data_srv = tokio::spawn(async move {
        let _ = axum::serve(data_listener, data_app).await;
    });
    let admin_srv = tokio::spawn(async move {
        let _ = axum::serve(admin_listener, admin_app).await;
    });

    let client = reqwest::Client::new();
    let data_base = format!("http://{data_addr}");
    let admin_base = format!("http://{admin_addr}");
    let now = chrono::Utc::now().timestamp();

    // 1. OIDC JWT (clinical, unlimited budget, SOC role): tries X-GW-Mode: passthrough -> team forces anonymize!
    let clinical_jwt = idp.sign_jwt(json!({
        "iss": "https://idp.aegis.local",
        "aud": "api://aegis-gw",
        "sub": "user-elena-1",
        "preferred_username": "dra.elena",
        "department": "clinical",
        "roles": ["Aegis.SOC"],
        "exp": now + 600,
        "iat": now
    }));

    for _ in 0..2 {
        let resp = client
            .post(format!("{data_base}/v1/chat/completions"))
            .bearer_auth(&clinical_jwt)
            .header("X-GW-Mode", "passthrough") // Must be overridden by clinical force_mode=anonymize!
            .json(&json!({
                "model": "qwen4",
                "messages": [{"role": "user", "content": "Paciente con DNI 12345678Z"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        // Rehydrated cleanly back to client
        assert!(body["choices"][0]["message"]["content"].as_str().unwrap().contains("12345678Z"));
    }
    // Upstream NEVER saw the real DNI because clinical force_mode=anonymize won over X-GW-Mode: passthrough
    {
        let prompts = seen_prompts.lock().unwrap();
        assert!(prompts[0].contains("<DNI_1>"));
        assert!(!prompts[0].contains("12345678Z"));
    }

    // 2. Expired JWT and wrong-audience JWT -> 401 Unauthorized
    let expired_jwt = idp.sign_jwt(json!({
        "iss": "https://idp.aegis.local",
        "aud": "api://aegis-gw",
        "sub": "u2",
        "exp": now - 120
    }));
    assert_eq!(
        client
            .post(format!("{data_base}/v1/chat/completions"))
            .bearer_auth(&expired_jwt)
            .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let wrong_aud_jwt = idp.sign_jwt(json!({
        "iss": "https://idp.aegis.local",
        "aud": "api://other-service",
        "sub": "u3",
        "exp": now + 600
    }));
    assert_eq!(
        client
            .post(format!("{data_base}/v1/chat/completions"))
            .bearer_auth(&wrong_aud_jwt)
            .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "hi"}]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 3. Contractors team: disallowed model -> 403, denied tool -> 403, finite 100-token budget -> 429
    let denied_model = client
        .post(format!("{data_base}/v1/chat/completions"))
        .bearer_auth("contractor_api_key")
        .json(&json!({"model": "gpt-cloud", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_model.status(), StatusCode::FORBIDDEN);

    let denied_tool = client
        .post(format!("{data_base}/v1/chat/completions"))
        .bearer_auth("contractor_api_key")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "TRIGGER_SHELL"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(denied_tool.status(), StatusCode::FORBIDDEN);
    let dt_body: Value = denied_tool.json().await.unwrap();
    assert_eq!(dt_body["error"]["rule"], "team_policy:denied_tool");

    // First normal call consumes 120 tokens (> 100 budget) -> succeeds, next call MUST return 429!
    let ok_call = client
        .post(format!("{data_base}/v1/chat/completions"))
        .bearer_auth("contractor_api_key")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "normal query"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_call.status(), StatusCode::OK);

    let over_budget = client
        .post(format!("{data_base}/v1/chat/completions"))
        .bearer_auth("contractor_api_key")
        .json(&json!({"model": "qwen4", "messages": [{"role": "user", "content": "second query"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(over_budget.status(), StatusCode::TOO_MANY_REQUESTS);

    // 4. OIDC Control Plane RBAC + FinOps /_admin/teams/usage + Prometheus metrics
    let me: Value = client
        .get(format!("{admin_base}/_admin/me"))
        .bearer_auth(&clinical_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["user"], "dra.elena");
    assert_eq!(me["role"], "soc_analyst");
    assert_eq!(me["auth_source"], "oidc_jwt");

    // SocAnalyst cannot reload (Admin only -> 403)
    assert_eq!(
        client
            .post(format!("{admin_base}/_admin/reload"))
            .bearer_auth(&clinical_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Employee JWT with no mapped admin role -> 403 on Control Plane
    let plain_emp_jwt = idp.sign_jwt(json!({
        "iss": "https://idp.aegis.local",
        "aud": "api://aegis-gw",
        "sub": "emp-1",
        "preferred_username": "juan",
        "roles": ["employee"],
        "exp": now + 600
    }));
    assert_eq!(
        client
            .get(format!("{admin_base}/_admin/me"))
            .bearer_auth(&plain_emp_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // FinOps teams usage snapshot reflects clinical (unlimited, 240 tokens) & contractors (100 budget, 120 used)
    let usage: Value = client
        .get(format!("{admin_base}/_admin/teams/usage"))
        .bearer_auth(&clinical_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(usage["budget_exceeded_total"], 1);
    let teams = usage["teams"].as_array().unwrap();
    let clin = teams.iter().find(|t| t["team"] == "clinical").unwrap();
    assert_eq!(clin["unlimited"], true);
    assert_eq!(clin["tokens_used_today"], 240);
    let cont = teams.iter().find(|t| t["team"] == "contractors").unwrap();
    assert_eq!(cont["unlimited"], false);
    assert_eq!(cont["daily_token_budget"], 100);
    assert_eq!(cont["tokens_used_today"], 120);

    // Prometheus metrics expose team budget counters & gauges
    let metrics_txt = client
        .get(format!("{admin_base}/metrics"))
        .bearer_auth(&clinical_jwt)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_txt.contains("aegis_team_budget_exceeded_total 1"));
    assert!(metrics_txt.contains("aegis_team_tokens_used_today{team=\"clinical\",unlimited=\"true\"} 240"));

    data_srv.abort();
    admin_srv.abort();
    mock_srv.abort();
}
