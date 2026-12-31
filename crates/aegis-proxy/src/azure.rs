use std::net::SocketAddr;
use std::sync::Arc;

use aegis_core::MtlsPeerIdentity;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use serde::Deserialize;

use crate::GatewayState;
use crate::completions::handle_chat_completions_with_override;
use crate::pipeline::json_error;
use crate::responses::handle_openai_responses_with_override;

#[derive(Debug, Deserialize, Default)]
pub struct AzureQuery {
    #[serde(rename = "api-version")]
    pub api_version: Option<String>,
}

/// Strict allowlist for Azure deployment & `api-version` segments to prevent SSRF/path traversal.
pub(crate) fn is_safe_azure_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Native Microsoft Azure OpenAI Chat Completions endpoint:
/// `POST /openai/deployments/{deployment}/chat/completions?api-version=...`
pub async fn handle_azure_chat_completions(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    Path(deployment): Path<String>,
    Query(query): Query<AzureQuery>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if !is_safe_azure_segment(&deployment) {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Azure deployment identifier: '{deployment}'"),
        );
    }
    if let Some(ref ver) = query.api_version
        && !is_safe_azure_segment(ver)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Azure api-version query parameter: '{ver}'"),
        );
    }

    handle_chat_completions_with_override(
        state,
        peer_addr,
        mtls,
        headers,
        body_bytes,
        Some(deployment),
        query.api_version,
    )
    .await
}

/// Native Microsoft Azure OpenAI Responses API endpoint:
/// `POST /openai/deployments/{deployment}/responses?api-version=...`
pub async fn handle_azure_responses(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    Path(deployment): Path<String>,
    Query(query): Query<AzureQuery>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    if !is_safe_azure_segment(&deployment) {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Azure deployment identifier: '{deployment}'"),
        );
    }
    if let Some(ref ver) = query.api_version
        && !is_safe_azure_segment(ver)
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Azure api-version query parameter: '{ver}'"),
        );
    }

    handle_openai_responses_with_override(
        state,
        peer_addr,
        mtls,
        headers,
        body_bytes,
        Some(deployment),
        query.api_version,
    )
    .await
}
