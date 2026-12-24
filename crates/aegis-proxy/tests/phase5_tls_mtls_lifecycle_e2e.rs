use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{AdminKeyConfig, AdminRole, AegisConfig, TlsConfig, UpstreamConfig};
use aegis_proxy::tls::{build_tls_acceptor, serve_with_tls_and_shutdown};
use aegis_proxy::{GatewayState, build_admin_router, build_data_router};
use aegis_telemetry::{AuditRecord, verify_audit_file};
use axum::routing::post;
use axum::{Json, Router};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use reqwest::{Certificate, Identity, StatusCode};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;

struct TestPki {
    dir: std::path::PathBuf,
    ca_cert_pem: String,
    ca_cert_path: String,
    server_cert_path: String,
    server_key_path: String,
    valid_client_pem: Vec<u8>,
    rogue_client_pem: Vec<u8>,
}

impl TestPki {
    fn generate(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("aegis_tls_e2e_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1. Trusted CA
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Aegis Test Internal CA");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        // 2. Server cert for localhost / 127.0.0.1 signed by CA
        let mut srv_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()]).unwrap();
        let mut srv_dn = DistinguishedName::new();
        srv_dn.push(DnType::CommonName, "aegis-gw.local");
        srv_params.distinguished_name = srv_dn;
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        // 3. Valid mTLS client cert (CN=agent-billing-01) signed by CA
        let mut cli_params = CertificateParams::new(vec!["agent-billing-01".to_string()]).unwrap();
        let mut cli_dn = DistinguishedName::new();
        cli_dn.push(DnType::CommonName, "agent-billing-01");
        cli_params.distinguished_name = cli_dn;
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        // 4. Rogue untrusted CA + rogue client cert
        let mut rogue_ca_params = CertificateParams::new(vec![]).unwrap();
        rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let rogue_ca_key = KeyPair::generate().unwrap();
        let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
        let rogue_cli_params = CertificateParams::new(vec!["rogue-agent".to_string()]).unwrap();
        let rogue_cli_key = KeyPair::generate().unwrap();
        let rogue_cli_cert = rogue_cli_params
            .signed_by(&rogue_cli_key, &rogue_ca_cert, &rogue_ca_key)
            .unwrap();

        let ca_cert_path = dir.join("ca.crt");
        let server_cert_path = dir.join("server.crt");
        let server_key_path = dir.join("server.key");
        std::fs::write(&ca_cert_path, ca_cert.pem()).unwrap();
        std::fs::write(&server_cert_path, srv_cert.pem()).unwrap();
        std::fs::write(&server_key_path, srv_key.serialize_pem()).unwrap();

        let valid_client_pem = format!("{}\n{}", cli_cert.pem(), cli_key.serialize_pem()).into_bytes();
        let rogue_client_pem =
            format!("{}\n{}", rogue_cli_cert.pem(), rogue_cli_key.serialize_pem()).into_bytes();

        Self {
            dir,
            ca_cert_pem: ca_cert.pem(),
            ca_cert_path: ca_cert_path.to_string_lossy().to_string(),
            server_cert_path: server_cert_path.to_string_lossy().to_string(),
            server_key_path: server_key_path.to_string_lossy().to_string(),
            valid_client_pem,
            rogue_client_pem,
        }
    }
}

impl Drop for TestPki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn e2e_native_rustls_mtls_enforces_client_cert_and_attributes_cn() {
    let pki = TestPki::generate("mtls");

    // Mock upstream LLM
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let mock_app = Router::new().route(
        "/v1/chat/completions",
        post(|| async {
            Json(json!({
                "id": "chatcmpl-mtls-1",
                "object": "chat.completion",
                "model": "qwen4",
                "choices": [{
                    "index": 0,
                    "message": {"role": "assistant", "content": "mTLS verified ok"},
                    "finish_reason": "stop"
                }],
                "usage": {"prompt_tokens": 5, "completion_tokens": 4, "total_tokens": 9}
            }))
        }),
    );
    let mock_srv = tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let mut cfg = AegisConfig::default();
    cfg.auth.require_auth = true; // No API keys configured -> ONLY verified mTLS certs can pass!
    cfg.telemetry.audit_jsonl_path = None;
    cfg.server.data_tls = TlsConfig {
        enabled: true,
        cert_path: Some(pki.server_cert_path.clone()),
        key_path: Some(pki.server_key_path.clone()),
        client_ca_path: Some(pki.ca_cert_path.clone()),
    };
    cfg.upstreams.insert(
        "basalt-local".to_string(),
        UpstreamConfig {
            base_url: format!("http://{mock_addr}"),
            max_in_flight: 4,
            max_queue_depth: 8,
            queue_timeout_ms: 5000,
            request_timeout_ms: 10000,
            models: vec!["qwen4".to_string()],
            api_key: None,
            api_key_env: None,
            ..UpstreamConfig::default()
        },
    );
    cfg.validate().expect("valid mTLS config");

    let tls_acceptor = build_tls_acceptor(&cfg.server.data_tls).expect("tls acceptor");
    let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_addr = data_listener.local_addr().unwrap();
    let state = GatewayState::new(cfg, data_addr).unwrap();
    let data_app = build_data_router(Arc::clone(&state));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let srv = tokio::spawn(async move {
        serve_with_tls_and_shutdown(
            data_listener,
            data_app,
            Some(tls_acceptor),
            shutdown_rx,
            Duration::from_secs(2),
            "test-mtls",
        )
        .await
    });

    let ca_cert = Certificate::from_pem(pki.ca_cert_pem.as_bytes()).unwrap();
    let url = format!("https://127.0.0.1:{}/v1/chat/completions", data_addr.port());
    let payload = json!({
        "model": "qwen4",
        "messages": [{"role": "user", "content": "Hello over mTLS"}]
    });

    // 1. Client WITHOUT client certificate MUST fail TLS handshake
    let no_cert_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .build()
        .unwrap();
    assert!(
        no_cert_client.post(&url).json(&payload).send().await.is_err(),
        "mTLS must reject clients without a certificate"
    );

    // 2. Client with certificate from ROGUE CA MUST fail TLS handshake
    let rogue_id = Identity::from_pem(&pki.rogue_client_pem).unwrap();
    let rogue_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert.clone())
        .identity(rogue_id)
        .build()
        .unwrap();
    assert!(
        rogue_client.post(&url).json(&payload).send().await.is_err(),
        "mTLS must reject certificates signed by untrusted CA"
    );

    // 3. Client with valid CA-signed cert (CN=agent-billing-01) succeeds & gets MtlsCert attribution
    let valid_id = Identity::from_pem(&pki.valid_client_pem).unwrap();
    let valid_client = reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(valid_id)
        .build()
        .unwrap();
    let resp = valid_client
        .post(&url)
        .json(&payload)
        .send()
        .await
        .expect("mTLS request should succeed");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], "mTLS verified ok");

    // Verify telemetry recorded mTLS CN identity
    let snap = state.telemetry.snapshot();
    let rec = snap.recent_requests.first().expect("recorded request");
    assert_eq!(rec.user, "agent-billing-01");
    assert_eq!(rec.auth_source, "mtls_cert");

    // 4. Graceful shutdown drains cleanly
    state.set_ready(false);
    let readyz = valid_client
        .get(format!("https://127.0.0.1:{}/readyz", data_addr.port()))
        .send()
        .await
        .unwrap();
    assert_eq!(readyz.status(), StatusCode::SERVICE_UNAVAILABLE);

    let _ = shutdown_tx.send(true);
    let res = tokio::time::timeout(Duration::from_secs(3), srv)
        .await
        .expect("server should drain cleanly within timeout")
        .expect("join ok");
    assert!(res.is_ok());
    mock_srv.abort();
}

#[tokio::test]
async fn e2e_hot_reload_updates_custom_terms_and_policy_with_admin_rbac_and_blake3_audit() {
    let dir = std::env::temp_dir().join(format!("aegis_reload_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("aegis-gw.toml");
    let audit_path = dir.join("audit.jsonl");

    let mut cfg = AegisConfig::default();
    cfg.telemetry.audit_jsonl_path = Some(audit_path.to_string_lossy().to_string());
    cfg.telemetry.audit_hash_chain = true;
    cfg.admin_auth.require_auth = true;
    cfg.admin_auth.keys = vec![
        AdminKeyConfig {
            key: Some("adm_reload_key".to_string()),
            key_env: None,
            user: "adrian.admin".to_string(),
            role: AdminRole::Admin,
        },
        AdminKeyConfig {
            key: Some("soc_reload_key".to_string()),
            key_env: None,
            user: "maria.soc".to_string(),
            role: AdminRole::SocAnalyst,
        },
    ];
    cfg.policy.injection_block_threshold = 0.85;
    cfg.anonymizer.custom_terms = vec![];
    std::fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    let state = GatewayState::new_with_config_path(
        cfg.clone(),
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Some(cfg_path.clone()),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = build_admin_router(Arc::clone(&state));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        serve_with_tls_and_shutdown(
            listener,
            app,
            None,
            shutdown_rx,
            Duration::from_secs(2),
            "test-reload",
        )
        .await
    });

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. /readyz returns 200 OK initially
    let rz: Value = client
        .get(format!("{base}/readyz"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rz["ready"], true);

    // 2. Before reload, "ProyectoOlimpo" is NOT anonymized and threshold is 0.85
    let pg1: Value = client
        .post(format!("{base}/_admin/playground"))
        .bearer_auth("adm_reload_key")
        .json(&json!({"text": "Informe confidencial de ProyectoOlimpo"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pg1["anonymized"], "Informe confidencial de ProyectoOlimpo");
    assert!((pg1["injection_threshold"].as_f64().unwrap() - 0.85).abs() < 1e-3);

    // 3. SocAnalyst MUST get 403 Forbidden on POST /_admin/reload
    let forbid = client
        .post(format!("{base}/_admin/reload"))
        .bearer_auth("soc_reload_key")
        .send()
        .await
        .unwrap();
    assert_eq!(forbid.status(), StatusCode::FORBIDDEN);

    // 4. Update config on disk: add custom_terms + lower threshold to 0.72
    let mut updated = cfg.clone();
    updated.anonymizer.custom_terms = vec!["ProyectoOlimpo".to_string()];
    updated.policy.injection_block_threshold = 0.72;
    std::fs::write(&cfg_path, toml::to_string_pretty(&updated).unwrap()).unwrap();

    // 5. Admin triggers hot-reload -> 200 OK without restarting server
    let rel_resp = client
        .post(format!("{base}/_admin/reload"))
        .bearer_auth("adm_reload_key")
        .send()
        .await
        .unwrap();
    assert_eq!(rel_resp.status(), StatusCode::OK);
    let rel: Value = rel_resp.json().await.unwrap();
    assert_eq!(rel["status"], "reloaded");
    assert_eq!(rel["decided_by"], "adrian.admin (admin)");
    assert_eq!(rel["summary"]["custom_terms_count"], 1);

    // 6. Playground immediately redacts "ProyectoOlimpo" and reflects 0.72 threshold!
    let pg2: Value = client
        .post(format!("{base}/_admin/playground"))
        .bearer_auth("adm_reload_key")
        .json(&json!({"text": "Informe confidencial de ProyectoOlimpo"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pg2["anonymized"].as_str().unwrap().contains("<TERM_1>"),
        "hot-reloaded custom term should be anonymized immediately: {pg2}"
    );
    assert!((pg2["injection_threshold"].as_f64().unwrap() - 0.72).abs() < 1e-3);

    // 7. Verify BLAKE3 audit ledger sealed admin:config_reload
    tokio::time::sleep(Duration::from_millis(80)).await;
    let rep = verify_audit_file(&audit_path).unwrap();
    assert!(rep.valid, "audit chain invalid: {rep:?}");
    let raw = std::fs::read_to_string(&audit_path).unwrap();
    let records: Vec<AuditRecord> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(records.iter().any(|r| {
        r.policy_rule.as_deref() == Some("admin:config_reload")
            && r.user == "adrian.admin (admin)"
            && r.policy_decision.as_deref() == Some("reloaded")
    }));

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), srv).await;
    let _ = std::fs::remove_dir_all(&dir);
}
