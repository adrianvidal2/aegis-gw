pub mod anthropic;
pub mod completions;
pub mod mcp_http;
pub mod rate_limit;
pub mod scheduler;
pub mod span_cache;
pub mod sse_parser;
pub mod sse_rehydrate;

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{AegisConfig, NoopSemanticDetector, SemanticDetector};
use aegis_mcp::McpFirewall;
use aegis_policy::{HitlDecisionInput, HitlQueue, PolicyEngine};
use aegis_telemetry::{EventLevel, TelemetryStore};
use aegis_tier0::Tier0Engine;
use aegis_tier1::OnnxSemanticDetector;
use aegis_vault::{SecretBroker, VaultStore};
use anyhow::{Context, Result};
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::net::TcpListener;
use tracing::info;

use crate::completions::handle_chat_completions;
use crate::rate_limit::RpmLimiter;
use crate::scheduler::UpstreamScheduler;
use crate::span_cache::SpanCache;

const ADMIN_UI_HTML: &str = include_str!("admin_ui.html");

pub struct GatewayState {
    pub config: AegisConfig,
    pub data_local_addr: SocketAddr,
    pub telemetry: Arc<TelemetryStore>,
    pub tier0: Arc<Tier0Engine>,
    pub semantic: Arc<dyn SemanticDetector>,
    pub vault: Arc<VaultStore>,
    pub secrets: Arc<SecretBroker>,
    pub policy: Arc<PolicyEngine>,
    pub hitl: Arc<HitlQueue>,
    pub mcp: Arc<McpFirewall>,
    pub span_cache: Arc<SpanCache>,
    pub rpm_limiter: Arc<RpmLimiter>,
    pub schedulers: BTreeMap<String, Arc<UpstreamScheduler>>,
    pub http_client: reqwest::Client,
}

impl GatewayState {
    pub fn new(config: AegisConfig, data_local_addr: SocketAddr) -> Result<Arc<Self>> {
        let telemetry = Arc::new(TelemetryStore::new(&config));
        let tier0 = Arc::new(
            Tier0Engine::new(&config.anonymizer).context("failed to build Tier 0 engine")?,
        );
        let semantic: Arc<dyn SemanticDetector> = if config.semantic.enabled {
            Arc::new(
                OnnxSemanticDetector::from_config(&config.semantic)
                    .context("failed to initialize Tier 1 ONNX semantic detector")?,
            )
        } else {
            Arc::new(NoopSemanticDetector)
        };
        let vault = Arc::new(VaultStore::new(&config.anonymizer));
        let secrets = Arc::new(SecretBroker::from_config(&config.vault));
        let policy = Arc::new(PolicyEngine::new(config.policy.clone()));
        let hitl = Arc::new(HitlQueue::new(config.policy.hitl_timeout_secs));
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

        Ok(Arc::new(Self {
            config,
            data_local_addr,
            telemetry,
            tier0,
            semantic,
            vault,
            secrets,
            policy,
            hitl,
            mcp,
            span_cache,
            rpm_limiter,
            schedulers,
            http_client,
        }))
    }
}

pub fn build_data_router(state: Arc<GatewayState>) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/messages", post(anthropic::handle_anthropic_messages))
        .route("/mcp/{server_id}", post(mcp_http::handle_mcp_http))
        .route("/v1/models", get(handle_models))
        .route("/healthz", get(handle_healthz))
        .with_state(state)
}

pub fn build_admin_router(state: Arc<GatewayState>) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::temporary("/_ui") }))
        .route("/_ui", get(handle_admin_ui))
        .route("/_admin/snapshot", get(handle_snapshot))
        .route("/_admin/events", get(handle_admin_events))
        .route("/_admin/traces/{id}", get(handle_get_trace))
        .route("/_admin/sessions/{id}/taint", get(handle_get_session_taint))
        .route("/_admin/hitl/pending", get(handle_hitl_pending))
        .route("/_admin/hitl/{id}/decide", post(handle_hitl_decide))
        .route("/_admin/mcp/pins", get(handle_mcp_pins))
        .route("/_admin/playground", post(handle_playground))
        .route("/metrics", get(handle_metrics))
        .route("/healthz", get(handle_healthz))
        .with_state(state)
}

pub async fn run_servers(config: AegisConfig) -> Result<()> {
    config.validate()?;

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

    let state = GatewayState::new(config, data_local_addr)?;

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

    state.telemetry.push_event(
        EventLevel::Info,
        None,
        format!(
            "aegis-gw started | data={} | admin=http://{}/_ui | mode={:?} | default_upstream={}",
            data_local_addr,
            admin_local_addr,
            state.config.routing.default_mode,
            state.config.routing.default_upstream
        ),
    );

    info!(
        "aegis-gw Data Plane listening on http://{}",
        data_local_addr
    );
    info!(
        "aegis-gw Control Plane UI on http://{}/_ui (metrics: /metrics)",
        admin_local_addr
    );

    let data_app = build_data_router(Arc::clone(&state))
        .into_make_service_with_connect_info::<SocketAddr>();
    let admin_app = build_admin_router(Arc::clone(&state));

    tokio::try_join!(
        async {
            axum::serve(data_listener, data_app)
                .await
                .context("data plane server error")
        },
        async {
            axum::serve(admin_listener, admin_app)
                .await
                .context("control plane server error")
        }
    )?;

    Ok(())
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, axum::Json(json!({ "status": "ok" })))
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
    Path(id): Path<String>,
    axum::Json(input): axum::Json<HitlDecisionInput>,
) -> Response {
    let approved = input.approved;
    let operator = input.operator.clone();
    match state.hitl.decide(&id, input) {
        Some(item) => {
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
            (
                StatusCode::OK,
                axum::Json(json!({
                    "status": if approved { "approved" } else { "denied" },
                    "id": item.id,
                    "tool_name": item.tool_name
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
            "pins": state.mcp.pins().list_pins()
        })),
    )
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
    vault_us: u64,
    rehydrate_us: u64,
    anonymized: String,
    rehydrated: String,
    redactions: Vec<aegis_vault::RedactionRecord>,
}

async fn handle_playground(
    State(state): State<Arc<GatewayState>>,
    axum::Json(req): axum::Json<PlaygroundReq>,
) -> Response {
    let t0 = Instant::now();
    let spans = state.tier0.scan(&req.text);
    let tier0_us = t0.elapsed().as_micros() as u64;

    let tv = Instant::now();
    let (anonymized, redactions) = match state.vault.anonymize_text(&req.session_id, &req.text, &spans) {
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
            vault_us,
            rehydrate_us,
            anonymized,
            rehydrated,
            redactions,
        }),
    )
        .into_response()
}

async fn handle_metrics(State(state): State<Arc<GatewayState>>) -> Response {
    let body = state.telemetry.render_prometheus();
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
