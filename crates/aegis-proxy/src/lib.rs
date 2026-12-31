pub mod anthropic;
pub mod azure;
pub mod completions;
pub mod dlp_guard;
pub mod gemini;
pub mod ha_redis;
pub mod mcp_http;
pub mod oidc;
pub mod output_guard;
pub mod rate_limit;
pub mod responses;
pub mod scheduler;
pub mod span_cache;
pub mod sse_parser;
pub mod sse_rehydrate;
pub mod team_budget;
pub mod tls;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use aegis_core::{
    AdminAuthConfig, AdminIdentity, AdminRole, AegisConfig, AuthConfig, NoopSemanticDetector,
    SemanticDetector,
};
use aegis_dlp::{ImageOcrEngine, build_ocr_engine};
use aegis_mcp::McpFirewall;
use aegis_policy::{
    HitlDecisionInput, HitlQueue, LearningFeedbackRecord, LearningStore, PolicyEngine,
    scan_invisible_unicode,
};
use aegis_telemetry::{
    AlertEvent, EventLevel, TelemetryStore, discover_audit_chain_files,
    generate_compliance_report_filtered, render_compliance_markdown, verify_audit_chain_files,
    verify_audit_file,
};
use aegis_tier0::Tier0Engine;
use aegis_tier1::{OnnxSemanticDetector, merge_tier0_and_tier1_spans};
use aegis_vault::{SecretBroker, VaultStore};
use anyhow::{Context, Result, bail};
use axum::Router;
use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::completions::handle_chat_completions;
use crate::ha_redis::HaStateSync;
use crate::oidc::OidcVerifier;
use crate::rate_limit::RpmLimiter;
use crate::scheduler::UpstreamScheduler;
use crate::span_cache::SpanCache;
use crate::team_budget::TeamBudgetTracker;

const ADMIN_UI_HTML: &str = include_str!("admin_ui.html");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadSummary {
    pub auth_keys_count: usize,
    pub admin_keys_count: usize,
    pub custom_terms_count: usize,
    pub policy_profile: String,
    pub injection_block_threshold: f32,
    pub tool_poisoning_block_threshold: f32,
}

pub struct GatewayState {
    pub config: AegisConfig,
    pub config_path: Option<PathBuf>,
    pub data_local_addr: SocketAddr,
    pub ready: Arc<AtomicBool>,
    pub live_auth: Arc<RwLock<AuthConfig>>,
    pub live_admin_auth: Arc<RwLock<AdminAuthConfig>>,
    pub live_tier0: Arc<RwLock<Arc<Tier0Engine>>>,
    pub live_ocr: Arc<RwLock<Arc<dyn ImageOcrEngine>>>,
    pub telemetry: Arc<TelemetryStore>,
    pub tier0: Arc<Tier0Engine>,
    pub semantic: Arc<dyn SemanticDetector>,
    pub vault: Arc<VaultStore>,
    pub ha_sync: Option<Arc<HaStateSync>>,
    pub secrets: Arc<SecretBroker>,
    pub policy: Arc<PolicyEngine>,
    pub hitl: Arc<HitlQueue>,
    pub learning: Arc<LearningStore>,
    pub mcp: Arc<McpFirewall>,
    pub span_cache: Arc<SpanCache>,
    pub rpm_limiter: Arc<RpmLimiter>,
    pub team_budgets: Arc<TeamBudgetTracker>,
    pub oidc: Arc<OidcVerifier>,
    pub schedulers: BTreeMap<String, Arc<UpstreamScheduler>>,
    pub http_client: reqwest::Client,
}

impl GatewayState {
    pub fn new(config: AegisConfig, data_local_addr: SocketAddr) -> Result<Arc<Self>> {
        Self::new_with_config_path(config, data_local_addr, None)
    }

    pub fn new_with_config_path(
        config: AegisConfig,
        data_local_addr: SocketAddr,
        config_path: Option<PathBuf>,
    ) -> Result<Arc<Self>> {
        let semantic: Arc<dyn SemanticDetector> = if config.semantic.enabled {
            Arc::new(
                OnnxSemanticDetector::from_config(&config.semantic)
                    .context("failed to initialize Tier 1 ONNX semantic detector")?,
            )
        } else {
            Arc::new(NoopSemanticDetector)
        };
        Self::new_with_semantic(config, data_local_addr, config_path, semantic)
    }

    pub fn new_with_semantic(
        config: AegisConfig,
        data_local_addr: SocketAddr,
        config_path: Option<PathBuf>,
        semantic: Arc<dyn SemanticDetector>,
    ) -> Result<Arc<Self>> {
        let telemetry = Arc::new(TelemetryStore::new(&config));
        let tier0 = Arc::new(
            Tier0Engine::new(&config.anonymizer).context("failed to build Tier 0 engine")?,
        );
        let ha_shared_secret = if config.ha.enabled {
            config.ha.resolved_master_key()
        } else {
            None
        };
        let vault = Arc::new(VaultStore::new_with_shared_key(
            &config.anonymizer,
            ha_shared_secret.as_deref(),
        ));
        let ha_sync = HaStateSync::from_config(&config.ha).map(Arc::new);
        let secrets = Arc::new(SecretBroker::from_config(&config.vault));
        let policy = Arc::new(PolicyEngine::new(config.policy.clone()));
        let hitl = Arc::new(HitlQueue::new(config.policy.hitl_timeout_secs));
        let learning = Arc::new(LearningStore::new(config.learning.clone()));
        let mcp = Arc::new(
            McpFirewall::with_semantic(
                config.mcp.clone(),
                Arc::clone(&tier0),
                Arc::clone(&semantic),
                Arc::clone(&vault),
                Arc::clone(&secrets),
                Arc::clone(&policy),
                Arc::clone(&hitl),
            )
            .context("failed to build MCP firewall")?,
        );
        let span_cache = Arc::new(SpanCache::new(4096));
        let rpm_limiter = Arc::new(RpmLimiter::new());
        let team_budgets = Arc::new(TeamBudgetTracker::new());
        let oidc = Arc::new(OidcVerifier::new(config.auth.oidc.clone()));

        let mut schedulers = BTreeMap::new();
        for (name, up) in &config.upstreams {
            schedulers.insert(
                name.clone(),
                UpstreamScheduler::new(
                    name.clone(),
                    up.max_in_flight,
                    up.max_queue_depth,
                    up.queue_timeout_ms,
                    Arc::clone(&telemetry),
                ),
            );
        }

        let http_client = reqwest::Client::builder()
            .pool_max_idle_per_host(16)
            .tcp_nodelay(true)
            .build()
            .context("failed to build upstream reqwest client")?;

        let live_auth = Arc::new(RwLock::new(config.auth.clone()));
        let live_admin_auth = Arc::new(RwLock::new(config.admin_auth.clone()));
        let live_tier0 = Arc::new(RwLock::new(Arc::clone(&tier0)));
        let ocr_engine = build_ocr_engine(&config.dlp.vision)
            .context("failed to initialize Vision DLP Layer-B OCR engine")?;
        let live_ocr = Arc::new(RwLock::new(ocr_engine));

        Ok(Arc::new(Self {
            config,
            config_path,
            data_local_addr,
            ready: Arc::new(AtomicBool::new(true)),
            live_auth,
            live_admin_auth,
            live_tier0,
            live_ocr,
            telemetry,
            tier0,
            semantic,
            vault,
            ha_sync,
            secrets,
            policy,
            hitl,
            learning,
            mcp,
            span_cache,
            rpm_limiter,
            team_budgets,
            oidc,
            schedulers,
            http_client,
        }))
    }

    pub fn current_tier0(&self) -> Arc<Tier0Engine> {
        self.live_tier0
            .read()
            .expect("live_tier0 rwlock poisoned")
            .clone()
    }

    pub fn current_ocr(&self) -> Arc<dyn ImageOcrEngine> {
        self.live_ocr
            .read()
            .expect("live_ocr rwlock poisoned")
            .clone()
    }

    pub fn current_auth(&self) -> AuthConfig {
        self.live_auth
            .read()
            .expect("live_auth rwlock poisoned")
            .clone()
    }

    pub fn current_admin_auth(&self) -> AdminAuthConfig {
        self.live_admin_auth
            .read()
            .expect("live_admin_auth rwlock poisoned")
            .clone()
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Hot-reloads auth keys, admin RBAC keys, Tier-0 custom_terms, and IFC policy thresholds/rules
    /// from the configured TOML file without dropping in-flight connections or active IFC sessions.
    pub fn reload_from_disk(&self) -> Result<ReloadSummary> {
        let Some(ref path) = self.config_path else {
            bail!("hot-reload requires starting aegis-gw with `--config <path>`");
        };
        let new_cfg = AegisConfig::from_file(path)
            .with_context(|| format!("hot-reload failed validation for {}", path.display()))?;
        self.apply_reloaded_config(new_cfg)
    }

    /// Validates and atomically applies hot-reloadable configuration sections.
    pub fn apply_reloaded_config(&self, new_cfg: AegisConfig) -> Result<ReloadSummary> {
        new_cfg.validate()?;
        let new_tier0 = Arc::new(
            Tier0Engine::new(&new_cfg.anonymizer)
                .context("hot-reload failed to rebuild Tier-0 engine")?,
        );
        let new_ocr = build_ocr_engine(&new_cfg.dlp.vision)
            .context("hot-reload failed to rebuild Vision DLP OCR engine")?;

        let summary = ReloadSummary {
            auth_keys_count: new_cfg.auth.keys.len(),
            admin_keys_count: new_cfg.admin_auth.keys.len(),
            custom_terms_count: new_cfg.anonymizer.custom_terms.len(),
            policy_profile: format!("{:?}", new_cfg.policy.profile),
            injection_block_threshold: new_cfg.policy.injection_block_threshold,
            tool_poisoning_block_threshold: new_cfg.policy.tool_poisoning_block_threshold,
        };

        self.oidc.reload_config(new_cfg.auth.oidc.clone());
        if let Ok(mut g) = self.live_auth.write() {
            *g = new_cfg.auth;
        }
        if let Ok(mut g) = self.live_admin_auth.write() {
            *g = new_cfg.admin_auth;
        }
        if let Ok(mut g) = self.live_tier0.write() {
            *g = new_tier0;
        }
        if let Ok(mut g) = self.live_ocr.write() {
            *g = new_ocr;
        }
        self.policy.reload_config(new_cfg.policy);
        self.span_cache.clear();

        self.telemetry.push_event(
            EventLevel::Info,
            None,
            format!(
                "Hot-reload applied: auth_keys={} admin_keys={} custom_terms={} policy={} (inj>={:.2}, mcp>={:.2})",
                summary.auth_keys_count,
                summary.admin_keys_count,
                summary.custom_terms_count,
                summary.policy_profile,
                summary.injection_block_threshold,
                summary.tool_poisoning_block_threshold,
            ),
        );

        Ok(summary)
    }
}

pub fn build_data_router(state: Arc<GatewayState>) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/responses", post(responses::handle_openai_responses))
        .route("/v1/files", post(dlp_guard::handle_openai_files))
        .route(
            "/openai/deployments/{deployment}/chat/completions",
            post(azure::handle_azure_chat_completions),
        )
        .route(
            "/openai/deployments/{deployment}/responses",
            post(azure::handle_azure_responses),
        )
        .route(
            "/v1beta/models/{model_action}",
            post(gemini::handle_gemini_generate),
        )
        .route(
            "/v1/models/{model_action}",
            post(gemini::handle_gemini_generate),
        )
        .route("/v1/messages", post(anthropic::handle_anthropic_messages))
        .route("/mcp/{server_id}", post(mcp_http::handle_mcp_http))
        .route("/v1/models", get(handle_models))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .with_state(state)
}

pub fn build_admin_router(state: Arc<GatewayState>) -> Router {
    let protected = Router::new()
        .route("/_admin/me", get(handle_admin_me))
        .route("/_admin/snapshot", get(handle_snapshot))
        .route("/_admin/security/overview", get(handle_security_overview))
        .route("/_admin/events", get(handle_admin_events))
        .route("/_admin/traces/{id}", get(handle_get_trace))
        .route("/_admin/sessions/taint", get(handle_list_sessions_taint))
        .route("/_admin/sessions/{id}/taint", get(handle_get_session_taint))
        .route("/_admin/hitl/pending", get(handle_hitl_pending))
        .route("/_admin/hitl/{id}/decide", post(handle_hitl_decide))
        .route(
            "/_admin/learning/recommendations",
            get(handle_learning_recommendations),
        )
        .route("/_admin/mcp/pins", get(handle_mcp_pins))
        .route(
            "/_admin/mcp/pins/{server_id}/{tool_name}",
            delete(handle_mcp_unpin),
        )
        .route("/_admin/audit/verify", get(handle_audit_verify))
        .route("/_admin/compliance/report", get(handle_compliance_report))
        .route("/_admin/teams/usage", get(handle_teams_usage))
        .route("/_admin/playground", post(handle_playground))
        .route("/_admin/reload", post(handle_admin_reload))
        .route("/metrics", get(handle_metrics))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin_auth_middleware,
        ));

    Router::new()
        .route("/", get(|| async { Redirect::temporary("/_ui") }))
        .route("/_ui", get(handle_admin_ui))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .merge(protected)
        .with_state(state)
}

fn extract_admin_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(k) = headers.get("x-aegis-admin-key").and_then(|v| v.to_str().ok()) {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

async fn admin_auth_middleware(
    State(state): State<Arc<GatewayState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let admin_auth = state.current_admin_auth();

    if path == "/metrics" && admin_auth.allow_metrics_unauthenticated {
        req.extensions_mut().insert(AdminIdentity {
            user: "prometheus-scraper".to_string(),
            role: AdminRole::Auditor,
            auth_source: "metrics_open".to_string(),
        });
        return next.run(req).await;
    }

    if !admin_auth.require_auth {
        req.extensions_mut().insert(AdminIdentity {
            user: "local-dev".to_string(),
            role: AdminRole::Admin,
            auth_source: "dev_no_auth".to_string(),
        });
        return next.run(req).await;
    }

    let Some(token) = extract_admin_token(req.headers()) else {
        state.telemetry.record_admin_audit(
            "anonymous",
            "none",
            "admin:auth_missing",
            &format!("{method} {path}"),
            "unauthorized",
            401,
            None,
        );
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "error": "Control Plane authentication required",
                "code": 401
            })),
        )
            .into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"aegis-control-plane\""),
        );
        return resp;
    };

    let identity = if let Some(id) = admin_auth.authenticate(token) {
        Some(id)
    } else if state.oidc.is_enabled() && OidcVerifier::looks_like_jwt(token) {
        match state.oidc.verify_token(token).await {
            Ok(verified) => {
                if let Some(role) = verified.admin_role {
                    Some(AdminIdentity {
                        user: verified.user,
                        role,
                        auth_source: "oidc_jwt".to_string(),
                    })
                } else {
                    state.telemetry.record_admin_audit(
                        &verified.user,
                        "oidc_jwt",
                        "admin:rbac_denied",
                        &format!("{method} {path}"),
                        "forbidden",
                        403,
                        Some("OIDC token has no mapped Control Plane admin role".to_string()),
                    );
                    return (
                        StatusCode::FORBIDDEN,
                        axum::Json(json!({
                            "error": "OIDC identity has no mapped Control Plane role",
                            "code": 403
                        })),
                    )
                        .into_response();
                }
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let Some(identity) = identity else {
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!("Control Plane auth DENIED (invalid key) on {method} {path}"),
        );
        state.telemetry.record_admin_audit(
            "invalid-key",
            "admin_key",
            "admin:auth_failed",
            &format!("{method} {path}"),
            "unauthorized",
            401,
            None,
        );
        state.telemetry.emit_alert(AlertEvent {
            event_kind: "admin_auth_failed".to_string(),
            severity: "high".to_string(),
            title: "Control Plane authentication failure".to_string(),
            summary: format!("Rejected invalid Control Plane key on {method} {path}"),
            session_id: None,
            actor: Some("invalid-key".to_string()),
            rule: Some("admin:auth_failed".to_string()),
            target: Some(format!("{method} {path}")),
            timestamp: chrono::Utc::now(),
        });
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({
                "error": "Invalid Control Plane credentials",
                "code": 401
            })),
        )
            .into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"aegis-control-plane\""),
        );
        return resp;
    };

    // Enforce least-privilege RBAC per Control Plane route
    let required_role: Option<&str> = if method == Method::DELETE && path.starts_with("/_admin/mcp/pins/") {
        if !identity.role.can_mutate_pins() {
            Some("admin")
        } else {
            None
        }
    } else if method == Method::POST && path == "/_admin/reload" {
        if !identity.role.can_reload() {
            Some("admin")
        } else {
            None
        }
    } else if method == Method::POST && path.starts_with("/_admin/hitl/") && path.ends_with("/decide") {
        if !identity.role.can_decide_hitl() {
            Some("admin|soc_analyst")
        } else {
            None
        }
    } else if method == Method::GET && path == "/_admin/learning/recommendations" {
        if !identity.role.can_decide_hitl() {
            Some("admin|soc_analyst")
        } else {
            None
        }
    } else if method == Method::POST && path == "/_admin/playground" {
        if !identity.role.can_use_playground() {
            Some("admin|soc_analyst")
        } else {
            None
        }
    } else {
        None
    };

    if let Some(req_role) = required_role {
        let actor = identity.display_actor();
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!(
                "Control Plane RBAC DENIED for '{actor}' on {method} {path} (required={req_role})"
            ),
        );
        state.telemetry.record_admin_audit(
            &actor,
            &identity.auth_source,
            "admin:rbac_denied",
            &format!("{method} {path}"),
            "forbidden",
            403,
            Some(format!("required={req_role}")),
        );
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": format!("Insufficient role '{}' for {} {} (requires {})", identity.role.as_str(), method, path, req_role),
                "code": 403,
                "role": identity.role.as_str(),
                "required": req_role,
            })),
        )
            .into_response();
    }

    req.extensions_mut().insert(identity);
    next.run(req).await
}

async fn handle_admin_me(
    State(state): State<Arc<GatewayState>>,
    Extension(admin): Extension<AdminIdentity>,
) -> impl IntoResponse {
    let admin_auth = state.current_admin_auth();
    (
        StatusCode::OK,
        axum::Json(json!({
            "auth_required": admin_auth.require_auth,
            "user": admin.user,
            "role": admin.role.as_str(),
            "actor": admin.display_actor(),
            "auth_source": admin.auth_source,
            "permissions": {
                "can_read": admin.role.can_read(),
                "can_use_playground": admin.role.can_use_playground(),
                "can_decide_hitl": admin.role.can_decide_hitl(),
                "can_mutate_pins": admin.role.can_mutate_pins(),
                "can_reload": admin.role.can_reload(),
            }
        })),
    )
}

async fn handle_admin_reload(
    State(state): State<Arc<GatewayState>>,
    Extension(admin): Extension<AdminIdentity>,
) -> Response {
    let actor = admin.display_actor();
    match state.reload_from_disk() {
        Ok(summary) => {
            state.telemetry.record_admin_audit(
                &actor,
                &admin.auth_source,
                "admin:config_reload",
                state
                    .config_path
                    .as_deref()
                    .and_then(|p| p.to_str())
                    .unwrap_or("config"),
                "reloaded",
                200,
                Some(format!(
                    "auth_keys={} admin_keys={} custom_terms={} policy={}",
                    summary.auth_keys_count,
                    summary.admin_keys_count,
                    summary.custom_terms_count,
                    summary.policy_profile
                )),
            );
            (
                StatusCode::OK,
                axum::Json(json!({
                    "status": "reloaded",
                    "decided_by": actor,
                    "summary": summary
                })),
            )
                .into_response()
        }
        Err(err) => {
            state.telemetry.record_admin_audit(
                &actor,
                &admin.auth_source,
                "admin:config_reload",
                "config",
                "failed",
                400,
                Some(err.to_string()),
            );
            (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "error": err.to_string()
                })),
            )
                .into_response()
        }
    }
}

pub async fn run_servers(config: AegisConfig) -> Result<()> {
    run_servers_with_path(config, None).await
}

pub async fn run_servers_with_path(
    config: AegisConfig,
    config_path: Option<PathBuf>,
) -> Result<()> {
    config.validate()?;

    let data_tls = if config.server.data_tls.enabled {
        Some(
            tls::build_tls_acceptor(&config.server.data_tls)
                .context("failed to build Data Plane TLS acceptor")?,
        )
    } else {
        None
    };
    let admin_tls = if config.server.admin_tls.enabled {
        Some(
            tls::build_tls_acceptor(&config.server.admin_tls)
                .context("failed to build Control Plane TLS acceptor")?,
        )
    } else {
        None
    };

    let data_listener = TcpListener::bind(config.server.data_bind)
        .await
        .with_context(|| format!("failed to bind data plane on {}", config.server.data_bind))?;
    let data_local_addr = data_listener.local_addr()?;

    let admin_listener = TcpListener::bind(config.server.admin_bind)
        .await
        .with_context(|| {
            format!(
                "failed to bind control plane on {}",
                config.server.admin_bind
            )
        })?;
    let admin_local_addr = admin_listener.local_addr()?;

    let grace_period = Duration::from_secs(config.server.shutdown_grace_secs.max(1));
    let data_scheme = if data_tls.is_some() { "https" } else { "http" };
    let admin_scheme = if admin_tls.is_some() { "https" } else { "http" };
    let data_mtls = config.server.data_tls.enabled
        && config
            .server
            .data_tls
            .client_ca_path
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let state = GatewayState::new_with_config_path(config, data_local_addr, config_path)?;

    // Periodic vault & policy session TTL eviction (zeroizes expired encrypted sessions in RAM)
    let vault_bg = Arc::clone(&state.vault);
    let policy_bg = Arc::clone(&state.policy);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let _ = vault_bg.evict_expired();
            let _ = policy_bg.evict_expired();
        }
    });

    // Graceful shutdown (SIGINT/SIGTERM) + SIGHUP hot-reload watcher
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let signal_state = Arc::clone(&state);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sighup = signal(SignalKind::hangup()).ok();
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        info!("Received SIGINT — marking /readyz=503 and initiating graceful drain");
                        signal_state.set_ready(false);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            s.recv().await
                        } else {
                            std::future::pending::<Option<()>>().await
                        }
                    } => {
                        info!("Received SIGTERM — marking /readyz=503 and initiating graceful drain");
                        signal_state.set_ready(false);
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    _ = async {
                        if let Some(ref mut s) = sighup {
                            s.recv().await
                        } else {
                            std::future::pending::<Option<()>>().await
                        }
                    } => {
                        match signal_state.reload_from_disk() {
                            Ok(summary) => {
                                info!("SIGHUP hot-reload applied: {summary:?}");
                                signal_state.telemetry.record_admin_audit(
                                    "sighup-signal",
                                    "unix_signal",
                                    "admin:config_reload",
                                    "sighup",
                                    "reloaded",
                                    200,
                                    None,
                                );
                            }
                            Err(err) => {
                                warn!("SIGHUP hot-reload rejected (keeping active config): {err}");
                                signal_state.telemetry.push_event(
                                    EventLevel::Warn,
                                    None,
                                    format!("SIGHUP hot-reload rejected: {err}"),
                                );
                            }
                        }
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            signal_state.set_ready(false);
            let _ = shutdown_tx.send(true);
        }
    });

    state.telemetry.push_event(
        EventLevel::Info,
        None,
        format!(
            "aegis-gw started | data={data_scheme}://{data_local_addr}{} | admin={admin_scheme}://{admin_local_addr}/_ui | mode={:?} | default_upstream={}",
            if data_mtls { " (mTLS)" } else { "" },
            state.config.routing.default_mode,
            state.config.routing.default_upstream
        ),
    );

    info!(
        "aegis-gw Data Plane listening on {}://{}{}",
        data_scheme,
        data_local_addr,
        if data_mtls { " (mTLS enforced)" } else { "" }
    );
    info!(
        "aegis-gw Control Plane UI on {}://{}/_ui (metrics: /metrics, readyz: /readyz)",
        admin_scheme, admin_local_addr
    );

    let data_app = build_data_router(Arc::clone(&state));
    let admin_app = build_admin_router(Arc::clone(&state));

    tokio::try_join!(
        tls::serve_with_tls_and_shutdown(
            data_listener,
            data_app,
            data_tls,
            shutdown_rx.clone(),
            grace_period,
            "data-plane",
        ),
        tls::serve_with_tls_and_shutdown(
            admin_listener,
            admin_app,
            admin_tls,
            shutdown_rx,
            grace_period,
            "control-plane",
        ),
    )?;

    Ok(())
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, axum::Json(json!({ "status": "ok" })))
}

async fn handle_readyz(State(state): State<Arc<GatewayState>>) -> Response {
    if !state.is_ready() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({
                "status": "draining",
                "ready": false
            })),
        )
            .into_response();
    }
    if state.config.semantic.enabled && !state.semantic.is_active() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({
                "status": "tier1_unavailable",
                "ready": false
            })),
        )
            .into_response();
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "status": "ready",
            "ready": true,
            "tier1_active": state.semantic.is_active(),
            "data_tls": state.config.server.data_tls.enabled,
            "admin_tls": state.config.server.admin_tls.enabled,
        })),
    )
        .into_response()
}

async fn handle_models(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let mut data = Vec::new();
    for (up_name, up_cfg) in &state.config.upstreams {
        for model in &up_cfg.models {
            data.push(json!({
                "id": model,
                "object": "model",
                "owned_by": up_name,
            }));
        }
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "object": "list",
            "data": data,
        })),
    )
}

async fn handle_admin_ui() -> Html<&'static str> {
    Html(ADMIN_UI_HTML)
}

async fn handle_snapshot(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    axum::Json(state.telemetry.snapshot())
}

async fn handle_get_trace(
    State(state): State<Arc<GatewayState>>,
    Path(id): Path<u64>,
) -> Response {
    match state.telemetry.get_trace(id) {
        Some(trace) => (StatusCode::OK, axum::Json(trace)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": "trace not found or inspect_local disabled"})),
        )
            .into_response(),
    }
}

fn tier1_model_label(state: &GatewayState) -> String {
    if !state.semantic.is_active() {
        return "disabled".to_string();
    }
    let hash = state.semantic.model_version_hash();
    let short_hex: String = hash.iter().take(4).map(|b| format!("{b:02x}")).collect();
    let p = std::path::Path::new(&state.config.semantic.model_path);
    let label = p
        .parent()
        .and_then(|d| d.file_name())
        .or_else(|| p.file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("onnx-tier1");
    format!("{label} [{short_hex}]")
}

async fn handle_security_overview(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let sessions = state.policy.list_sessions(200);
    let armed_trifecta = sessions.iter().filter(|s| s.lethal_trifecta_armed).count();
    let pins = state.mcp.pins().list_pins();
    let quarantined = state.mcp.pins().list_quarantined();
    let pol = state.policy.config();
    let admin_auth = state.current_admin_auth();
    (
        StatusCode::OK,
        axum::Json(json!({
            "server_profile": format!("{:?}", state.config.server.profile),
            "policy_profile": format!("{:?}", pol.profile),
            "enforce_lethal_trifecta": pol.enforce_lethal_trifecta,
            "trifecta_action": format!("{:?}", pol.trifecta_action),
            "hitl_timeout_secs": pol.hitl_timeout_secs,
            "tier1_active": state.semantic.is_active(),
            "tier1_supports_pairwise": state.semantic.supports_pairwise(),
            "tier1_model_version": tier1_model_label(&state),
            "learning_enabled": state.learning.is_enabled(),
            "learning_feedback_records": state.learning.record_count(),
            "injection_block_threshold": pol.injection_block_threshold,
            "tool_poisoning_block_threshold": pol.tool_poisoning_block_threshold,
            "pending_hitl_count": state.hitl.pending_count(),
            "active_taint_sessions": sessions.len(),
            "armed_trifecta_sessions": armed_trifecta,
            "mcp_enabled": state.config.mcp.enabled,
            "mcp_pins_count": pins.len(),
            "mcp_quarantined_count": quarantined.len(),
            "audit_hash_chain": state.config.telemetry.audit_hash_chain,
            "audit_jsonl_path": state.config.telemetry.audit_jsonl_path.as_deref().unwrap_or(""),
            "admin_auth_required": admin_auth.require_auth,
            "data_tls_enabled": state.config.server.data_tls.enabled,
            "admin_tls_enabled": state.config.server.admin_tls.enabled,
            "ready": state.is_ready(),
        })),
    )
}

async fn handle_list_sessions_taint(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(json!({
            "sessions": state.policy.list_sessions(100)
        })),
    )
}

async fn handle_get_session_taint(
    State(state): State<Arc<GatewayState>>,
    Path(session_id): Path<String>,
) -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(state.policy.session_snapshot(&session_id)),
    )
}

async fn handle_hitl_pending(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(json!({
            "pending": state.hitl.list_pending()
        })),
    )
}

async fn handle_hitl_decide(
    State(state): State<Arc<GatewayState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path(id): Path<String>,
    axum::Json(mut input): axum::Json<HitlDecisionInput>,
) -> Response {
    let approved = input.approved;
    // Immutable approver attribution: when Control Plane auth is enabled, NEVER trust client-supplied `operator`.
    let operator = if state.current_admin_auth().require_auth {
        let verified = admin.display_actor();
        input.operator = verified.clone();
        verified
    } else if input.operator.trim().is_empty() {
        admin.display_actor()
    } else {
        input.operator.clone()
    };
    let note_detail = input.note.clone();
    let feedback_label = input.feedback_label;
    match state.hitl.decide(&id, input) {
        Some(item) => {
            // Optional opt-in HITL Active Learning capture (stores ONLY pre-anonymized preview, 0 raw PII)
            let mut feedback_recorded = false;
            if let Some(label) = feedback_label
                && state.learning.is_enabled()
            {
                let tier0 = state.current_tier0();
                let preview_spans = tier0.scan(&item.arguments_preview);
                let anonymized_preview = if preview_spans.is_empty() {
                    item.arguments_preview.clone()
                } else {
                    state
                        .vault
                        .anonymize_text("learning-sanitize", &item.arguments_preview, &preview_spans)
                        .map(|(anon, _)| anon)
                        .unwrap_or_else(|_| "[REDACTED_PREVIEW]".to_string())
                };
                let rec = LearningFeedbackRecord {
                    timestamp: chrono::Utc::now(),
                    hitl_id: item.id.clone(),
                    team: item.team.clone(),
                    rule: item.rule.clone(),
                    server_id: item.server_id.clone(),
                    tool_name: item.tool_name.clone(),
                    anonymized_preview,
                    injection_score: item.injection_score,
                    tool_poisoning_score: item.tool_poisoning_score,
                    label,
                    approved,
                    decided_by: operator.clone(),
                    note: note_detail.clone(),
                };
                if let Ok(saved) = state.learning.record_feedback(rec) {
                    feedback_recorded = saved;
                }
            }

            state.telemetry.push_event(
                EventLevel::Policy,
                None,
                format!(
                    "HITL {} {} by '{}' for {}:{} (rule={})",
                    item.id,
                    if approved { "APPROVED" } else { "DENIED" },
                    operator,
                    item.server_id,
                    item.tool_name,
                    item.rule
                ),
            );
            state.telemetry.record_admin_audit(
                &operator,
                &admin.auth_source,
                "admin:hitl_decide",
                &format!("{}:{}", item.server_id, item.tool_name),
                if approved { "approved" } else { "denied" },
                200,
                Some(match note_detail {
                    Some(n) => format!("hitl_id={} rule={} note={}", item.id, item.rule, n),
                    None => format!("hitl_id={} rule={}", item.id, item.rule),
                }),
            );
            (
                StatusCode::OK,
                axum::Json(json!({
                    "status": if approved { "approved" } else { "denied" },
                    "id": item.id,
                    "tool_name": item.tool_name,
                    "decided_by": operator,
                    "feedback_recorded": feedback_recorded
                })),
            )
                .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": "HITL request not found or already resolved/expired"})),
        )
            .into_response(),
    }
}

async fn handle_mcp_pins(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        axum::Json(json!({
            "pins": state.mcp.pins().list_pins(),
            "quarantined": state.mcp.pins().list_quarantined(),
        })),
    )
}

async fn handle_mcp_unpin(
    State(state): State<Arc<GatewayState>>,
    Extension(admin): Extension<AdminIdentity>,
    Path((server_id, tool_name)): Path<(String, String)>,
) -> Response {
    let actor = admin.display_actor();
    if state.mcp.pins().unpin(&server_id, &tool_name) {
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!("MCP tool unpinned/released by '{actor}': {server_id}:{tool_name}"),
        );
        state.telemetry.record_admin_audit(
            &actor,
            &admin.auth_source,
            "admin:mcp_unpin",
            &format!("{server_id}:{tool_name}"),
            "unpinned",
            200,
            None,
        );
        (
            StatusCode::OK,
            axum::Json(json!({
                "status": "unpinned",
                "server_id": server_id,
                "tool_name": tool_name,
                "decided_by": actor,
            })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"error": "pin or quarantine record not found"})),
        )
            .into_response()
    }
}

async fn handle_audit_verify(State(state): State<Arc<GatewayState>>) -> Response {
    let Some(path_str) = state.config.telemetry.audit_jsonl_path.as_deref() else {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "exists": false,
                "valid": true,
                "path": "(disabled)",
                "total_lines": 0,
                "verified_chained_records": 0,
                "legacy_unhashed_records": 0,
                "last_seq": 0,
                "last_hash": null,
                "note": "audit_jsonl_path is not configured."
            })),
        )
            .into_response();
    };
    let path = std::path::Path::new(path_str);
    if !path.exists() {
        return (
            StatusCode::OK,
            axum::Json(json!({
                "exists": false,
                "valid": true,
                "path": path_str,
                "files_verified": 0,
                "total_lines": 0,
                "verified_chained_records": 0,
                "legacy_unhashed_records": 0,
                "last_seq": 0,
                "last_hash": null,
                "note": "Audit ledger file not yet created (no audited requests yet)."
            })),
        )
            .into_response();
    }
    let multi_files = {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let stem = path.file_stem().and_then(|s| s.to_str());
        discover_audit_chain_files(dir, stem).unwrap_or_default()
    };
    if multi_files.len() > 1 {
        return match verify_audit_chain_files(&multi_files) {
            Ok(rep) => (
                StatusCode::OK,
                axum::Json(json!({
                    "exists": true,
                    "path": path_str,
                    "files_verified": rep.files_verified,
                    "valid": rep.valid,
                    "total_lines": rep.total_lines,
                    "verified_chained_records": rep.verified_chained_records,
                    "legacy_unhashed_records": rep.legacy_unhashed_records,
                    "last_seq": rep.last_seq,
                    "last_hash": rep.last_hash,
                    "failure_file": rep.failure_file,
                    "failure_line": rep.failure_line,
                    "failure_reason": rep.failure_reason,
                })),
            )
                .into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(json!({"valid": false, "error": err.to_string()})),
            )
                .into_response(),
        };
    }
    match verify_audit_file(path) {
        Ok(rep) => (
            StatusCode::OK,
            axum::Json(json!({
                "exists": true,
                "path": path_str,
                "files_verified": 1,
                "valid": rep.valid,
                "total_lines": rep.total_lines,
                "verified_chained_records": rep.verified_chained_records,
                "legacy_unhashed_records": rep.legacy_unhashed_records,
                "last_seq": rep.last_seq,
                "last_hash": rep.last_hash,
                "failure_line": rep.failure_line,
                "failure_reason": rep.failure_reason,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"valid": false, "error": err.to_string()})),
        )
            .into_response(),
    }
}

async fn handle_learning_recommendations(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let pol = state.policy.config();
    let report = state.learning.compute_recommendations(
        pol.injection_block_threshold,
        pol.tool_poisoning_block_threshold,
    );
    (StatusCode::OK, axum::Json(report))
}

#[derive(Deserialize)]
struct ComplianceQuery {
    #[serde(default = "default_compliance_format")]
    format: String,
    #[serde(default)]
    engagement: Option<String>,
}

fn default_compliance_format() -> String {
    "json".to_string()
}

async fn handle_compliance_report(
    State(state): State<Arc<GatewayState>>,
    Query(q): Query<ComplianceQuery>,
) -> Response {
    let audit_path = state
        .config
        .telemetry
        .audit_jsonl_path
        .as_deref()
        .unwrap_or("aegis-audit.jsonl");
    match generate_compliance_report_filtered(
        std::path::Path::new(audit_path),
        q.engagement.as_deref(),
    ) {
        Ok(rep) => {
            if q.format.eq_ignore_ascii_case("markdown") || q.format.eq_ignore_ascii_case("md") {
                let md = render_compliance_markdown(&rep);
                let mut resp = Response::new(axum::body::Body::from(md));
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/markdown; charset=utf-8"),
                );
                resp.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=\"aegis-compliance-report.md\""),
                );
                resp
            } else {
                (StatusCode::OK, axum::Json(rep)).into_response()
            }
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(json!({"error": err.to_string()})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct PlaygroundReq {
    text: String,
    #[serde(default = "default_pg_session")]
    session_id: String,
}

fn default_pg_session() -> String {
    "playground".to_string()
}

#[derive(Serialize)]
struct PlaygroundResp {
    tier0_us: u64,
    tier1_active: bool,
    tier1_model: String,
    tier1_us: u64,
    vault_us: u64,
    rehydrate_us: u64,
    unicode_suspicious: bool,
    unicode_tags: usize,
    unicode_bidi: usize,
    unicode_zero_width: usize,
    injection_score: f32,
    tool_poisoning_score: f32,
    injection_threshold: f32,
    tool_poisoning_threshold: f32,
    injection_blocked: bool,
    tool_poisoning_blocked: bool,
    anonymized: String,
    rehydrated: String,
    redactions: Vec<aegis_vault::RedactionRecord>,
}

async fn handle_playground(
    State(state): State<Arc<GatewayState>>,
    axum::Json(req): axum::Json<PlaygroundReq>,
) -> Response {
    let tier0 = state.current_tier0();
    let t0 = Instant::now();
    let tier0_spans = tier0.scan(&req.text);
    let uni = scan_invisible_unicode(&req.text);
    let tier0_us = t0.elapsed().as_micros() as u64;

    let tier1_active = state.semantic.is_active();
    let tier1_model = tier1_model_label(&state);
    let mut tier1_us = 0u64;
    let mut injection_score = 0.0f32;
    let mut tool_poisoning_score = 0.0f32;

    let merged_spans = if tier1_active {
        let t1 = Instant::now();
        match state.semantic.analyze(&req.text, &tier0_spans).await {
            Ok(rep) => {
                tier1_us = t1.elapsed().as_micros() as u64;
                injection_score = rep.injection_score;
                tool_poisoning_score = rep.tool_poisoning_score;
                merge_tier0_and_tier1_spans(&req.text, &tier0_spans, rep.spans)
            }
            Err(_) => {
                tier1_us = t1.elapsed().as_micros() as u64;
                tier0_spans
            }
        }
    } else {
        tier0_spans
    };

    let pol = state.policy.config();
    let inj_thr = pol.injection_block_threshold;
    let mcp_thr = pol.tool_poisoning_block_threshold;

    let tv = Instant::now();
    let (anonymized, redactions) =
        match state
            .vault
            .anonymize_text(&req.session_id, &req.text, &merged_spans)
        {
            Ok(v) => v,
            Err(err) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    axum::Json(json!({"error": err.to_string()})),
                )
                    .into_response();
            }
        };
    let vault_us = tv.elapsed().as_micros() as u64;

    let tr = Instant::now();
    let rehydrated = state
        .vault
        .rehydrate_text(&req.session_id, &anonymized)
        .unwrap_or_else(|_| anonymized.clone());
    let rehydrate_us = tr.elapsed().as_micros() as u64;

    (
        StatusCode::OK,
        axum::Json(PlaygroundResp {
            tier0_us,
            tier1_active,
            tier1_model,
            tier1_us,
            vault_us,
            rehydrate_us,
            unicode_suspicious: uni.is_suspicious(),
            unicode_tags: uni.tag_chars,
            unicode_bidi: uni.bidi_controls,
            unicode_zero_width: uni.zero_width_chars,
            injection_score,
            tool_poisoning_score,
            injection_threshold: inj_thr,
            tool_poisoning_threshold: mcp_thr,
            injection_blocked: injection_score >= inj_thr,
            tool_poisoning_blocked: tool_poisoning_score >= mcp_thr,
            anonymized,
            rehydrated,
            redactions,
        }),
    )
        .into_response()
}

async fn handle_teams_usage(State(state): State<Arc<GatewayState>>) -> impl IntoResponse {
    let pol = state.policy.config();
    let teams = state.team_budgets.snapshot(&pol.teams);
    (
        StatusCode::OK,
        axum::Json(json!({
            "teams": teams,
            "budget_exceeded_total": state.team_budgets.budget_exceeded_total(),
        })),
    )
}

async fn handle_metrics(State(state): State<Arc<GatewayState>>) -> Response {
    let mut body = state.telemetry.render_prometheus();
    body.push_str(
        &state
            .team_budgets
            .render_prometheus_metrics(&state.policy.config().teams),
    );
    let mut resp = Response::new(axum::body::Body::from(body));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

async fn handle_admin_events(
    State(state): State<Arc<GatewayState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let mut rx = state.telemetry.subscribe();
    let telemetry = Arc::clone(&state.telemetry);
    let (tx, stream_rx) = tokio::sync::mpsc::unbounded_channel::<Result<Event, Infallible>>();

    tokio::spawn(async move {
        if let Ok(initial) = serde_json::to_string(&telemetry.snapshot())
            && tx.send(Ok(Event::default().data(initial))).is_err()
        {
            return;
        }

        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Ok(json) => {
                            if tx.send(Ok(Event::default().data(json))).is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            if let Ok(fresh) = serde_json::to_string(&telemetry.snapshot())
                                && tx.send(Ok(Event::default().data(fresh))).is_err()
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = tick.tick() => {
                    if let Ok(fresh) = serde_json::to_string(&telemetry.snapshot())
                        && tx.send(Ok(Event::default().data(fresh))).is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    Sse::new(tokio_stream::wrappers::UnboundedReceiverStream::new(stream_rx)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(5))
            .text("keepalive"),
    )
}
