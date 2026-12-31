//! Aegis AI Security Gateway HTTP/SSE/MCP proxy crate.
//!
//! Exposes the thin Data Plane and Control Plane routers (`build_data_router`, `build_admin_router`),
//! shared runtime state (`GatewayState`, `ReloadSummary`), and dual-plane server runner
//! (`run_servers`, `run_servers_with_path`).

pub mod admin_api;
pub mod anthropic;
pub mod azure;
pub mod completions;
pub mod dlp_guard;
pub mod gemini;
pub mod ha_redis;
pub mod mcp_http;
pub mod oidc;
pub mod output_guard;
pub mod pipeline;
pub mod rate_limit;
pub mod responses;
pub mod scheduler;
pub mod server;
pub mod span_cache;
pub mod sse_parser;
pub mod sse_rehydrate;
pub mod state;
pub mod team_budget;
pub mod tls;

use std::sync::Arc;

use axum::Router;
use axum::middleware;
use axum::response::Redirect;
use axum::routing::{delete, get, post};

pub use server::{run_servers, run_servers_with_path};
pub use state::{GatewayState, ReloadSummary};

use crate::admin_api::{
    admin_auth_middleware, handle_admin_events, handle_admin_me, handle_admin_reload,
    handle_admin_ui, handle_admin_ui_css, handle_admin_ui_js, handle_audit_verify,
    handle_compliance_report, handle_get_session_taint, handle_get_trace, handle_healthz,
    handle_hitl_decide, handle_hitl_pending, handle_learning_recommendations,
    handle_list_sessions_taint, handle_mcp_pins, handle_mcp_unpin, handle_metrics, handle_models,
    handle_playground, handle_readyz, handle_security_overview, handle_snapshot,
    handle_teams_usage,
};
use crate::completions::handle_chat_completions;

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
        .route("/_ui/styles.css", get(handle_admin_ui_css))
        .route("/_ui/app.js", get(handle_admin_ui_js))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .merge(protected)
        .with_state(state)
}
