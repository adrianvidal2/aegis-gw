use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{GatewayMode, MtlsPeerIdentity};
use aegis_mcp::{McpInterceptOutcome, McpServerOutcome};
use aegis_telemetry::{AlertEvent, EventLevel, RequestPhase, resolve_local_tcp_peer};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde_json::{Value, json};

use crate::GatewayState;
use crate::completions::{
    attach_aegis_headers, extract_engagement_id, json_error, resolve_identity_fast,
    scope_session_with_engagement,
};

/// Hardened Streamable HTTP / JSON-RPC 2.0 MCP Firewall endpoint (`POST /mcp/{server_id}`).
///
/// Enforces authentication, RPM limits, Tool Pinning (anti Rug-Pull), Tool Poisoning quarantine,
/// Path Traversal / SSRF / Egress Allowlist, IFC Lethal Trifecta + HITL approval queue,
/// Zero-Exposure Secret Injection + Canary Exfiltration Trap, and hash-chained audit logging.
pub async fn handle_mcp_http(
    State(state): State<Arc<GatewayState>>,
    Path(server_id): Path<String>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let ingress_start = Instant::now();

    if !state.config.mcp.enabled {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "MCP firewall proxy is disabled in config".to_string(),
        );
    }

    let (identity, needs_async_peer_lookup, key_priority, _max_tokens_cap, key_rpm_limit) =
        match resolve_identity_fast(&state, peer_addr, &headers, mtls.map(|Extension(m)| m)).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    if let Some(rpm) = key_rpm_limit
        && let Err(retry_after) = state.rpm_limiter.check_and_record(&identity.user, rpm)
    {
        let mut resp = json_error(
            StatusCode::TOO_MANY_REQUESTS,
            format!("rate limit exceeded ({rpm} rpm); retry after {retry_after}s"),
        );
        if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return resp;
    }

    let Some(srv_cfg) = state.config.mcp.servers.get(&server_id).cloned() else {
        return json_error(
            StatusCode::NOT_FOUND,
            format!("MCP server '{server_id}' is not registered in [mcp.servers] (fail-closed)"),
        );
    };

    let Some(upstream_url) = srv_cfg.upstream_url.clone() else {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("MCP server '{server_id}' has no upstream_url configured for HTTP transport"),
        );
    };

    let mut rpc_payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid JSON-RPC 2.0 body: {err}"),
            );
        }
    };

    let engagement_id = match extract_engagement_id(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let raw_session_id = headers
        .get("mcp-session-id")
        .or_else(|| headers.get("x-gw-session"))
        .or_else(|| headers.get("x-aegis-session"))
        .or_else(|| headers.get("x-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("mcp:{}:{}:{}", server_id, identity.user, identity.source_ip));
    let session_id = scope_session_with_engagement(raw_session_id, engagement_id.as_deref());

    let method = rpc_payload
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let tool_label = rpc_payload
        .pointer("/params/name")
        .and_then(Value::as_str)
        .map(|t| format!("mcp:{server_id}:{t}"))
        .unwrap_or_else(|| format!("mcp:{server_id}:{method}"));

    let req_id = state.telemetry.next_request_id();
    let overhead_us = ingress_start.elapsed().as_micros() as u64;

    state.telemetry.start_request(
        req_id,
        &identity,
        tool_label.clone(),
        format!("mcp:{server_id}"),
        GatewayMode::Anonymize,
        key_priority,
        false,
        overhead_us,
        0,
        0,
        0,
    );
    state
        .telemetry
        .set_request_engagement(req_id, engagement_id);

    if needs_async_peer_lookup {
        let tel = Arc::clone(&state.telemetry);
        let data_local = state.data_local_addr;
        tokio::task::spawn_blocking(move || {
            if let Some(peer) = resolve_local_tcp_peer(peer_addr, data_local) {
                tel.enrich_local_peer(req_id, peer);
            }
        });
    }

    // 1. Client -> Server MCP Firewall inspection (Pinning, ArgGuard, IFC/HITL, SecretBroker Canary)
    match state
        .mcp
        .inspect_client_request(&server_id, &session_id, &mut rpc_payload)
        .await
    {
        McpInterceptOutcome::Forward { events, .. } => {
            for ev in events {
                state.telemetry.push_event(
                    EventLevel::Policy,
                    Some(req_id),
                    format!("#{req_id} [{}] {}", ev.rule, ev.message),
                );
            }
        }
        McpInterceptOutcome::Blocked {
            rule,
            reason,
            jsonrpc_error,
            ..
        } => {
            let is_trifecta = rule.starts_with("ifc:lethal_trifecta");
            state.telemetry.record_policy_block(is_trifecta);
            state
                .telemetry
                .set_request_policy(req_id, "deny".to_string(), Some(rule.clone()));
            state.telemetry.push_event(
                EventLevel::Policy,
                Some(req_id),
                format!("#{req_id} BLOCKED MCP [{rule}]: {reason}"),
            );
            let event_kind = if is_trifecta {
                "lethal_trifecta"
            } else if rule.contains("rug_pull") || rule.contains("pin") {
                "mcp_rug_pull"
            } else {
                "tier1_attack_blocked"
            };
            state.telemetry.emit_alert(AlertEvent {
                event_kind: event_kind.to_string(),
                severity: "critical".to_string(),
                title: format!("MCP Firewall blocked [{rule}] on server '{server_id}'"),
                summary: reason.clone(),
                session_id: Some(session_id.clone()),
                actor: Some(identity.display_actor()),
                rule: Some(rule.clone()),
                target: Some(server_id.clone()),
                timestamp: chrono::Utc::now(),
            });
            state.telemetry.finish_request(
                req_id,
                StatusCode::FORBIDDEN.as_u16(),
                RequestPhase::Rejected,
                0,
                0,
                0,
                0,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                Some(format!("[{rule}] {reason}")),
            );
            let mut resp = (StatusCode::FORBIDDEN, axum::Json(jsonrpc_error)).into_response();
            if let Ok(v) = HeaderValue::from_str(&rule) {
                resp.headers_mut().insert("x-aegis-policy-rule", v);
            }
            attach_aegis_headers(resp.headers_mut(), req_id, &session_id, 0);
            return resp;
        }
    }

    // 2. Forward sanitized/secret-injected JSON-RPC request to upstream MCP server
    let forward_bytes = match serde_json::to_vec(&rpc_payload) {
        Ok(b) => Bytes::from(b),
        Err(err) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to serialize MCP JSON-RPC payload: {err}"),
            );
        }
    };

    let upstream_start = Instant::now();
    let mut req_builder = state
        .http_client
        .post(&upstream_url)
        .timeout(Duration::from_millis(srv_cfg.request_timeout_ms))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(forward_bytes);

    if let Some(mcp_sid) = headers.get("mcp-session-id") {
        req_builder = req_builder.header("mcp-session-id", mcp_sid);
    }
    if let Some(ref key) = srv_cfg.resolved_api_key() {
        req_builder = req_builder.bearer_auth(key);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("MCP upstream '{server_id}' unreachable: {err}");
            state.telemetry.finish_request(
                req_id,
                StatusCode::BAD_GATEWAY.as_u16(),
                RequestPhase::Error,
                0,
                0,
                0,
                0,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                Some(msg.clone()),
            );
            return json_error(StatusCode::BAD_GATEWAY, msg);
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_session_hdr = upstream_resp.headers().get("mcp-session-id").cloned();
    let raw_resp = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            let msg = format!("failed reading MCP upstream '{server_id}' response: {err}");
            state.telemetry.finish_request(
                req_id,
                StatusCode::BAD_GATEWAY.as_u16(),
                RequestPhase::Error,
                0,
                0,
                0,
                0,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                Some(msg.clone()),
            );
            return json_error(StatusCode::BAD_GATEWAY, msg);
        }
    };

    // 3. Server -> Client MCP Firewall inspection (Poisoning quarantine, Rug-Pull, Sampling block, Secret scrub, PII anon)
    let (final_bytes, redacted_count, blocked_reverse) =
        if let Ok(mut resp_json) = serde_json::from_slice::<Value>(&raw_resp) {
            match state
                .mcp
                .inspect_server_message_async(
                    &server_id,
                    &session_id,
                    &mut resp_json,
                    Some(method.as_str()),
                )
                .await
            {
                McpServerOutcome::Forward {
                    events,
                    redacted_entities,
                    quarantined_tools,
                } => {
                    for ev in events {
                        state.telemetry.push_event(
                            EventLevel::Policy,
                            Some(req_id),
                            format!("#{req_id} [{}] {}", ev.rule, ev.message),
                        );
                    }
                    if quarantined_tools > 0 {
                        state.telemetry.record_policy_block(false);
                    }
                    let out = serde_json::to_vec(&resp_json)
                        .map(Bytes::from)
                        .unwrap_or(raw_resp);
                    (out, redacted_entities, None)
                }
                McpServerOutcome::BlockReverseRequest { rule, reason, .. } => {
                    state.telemetry.record_policy_block(false);
                    state.telemetry.set_request_policy(
                        req_id,
                        "deny".to_string(),
                        Some(rule.clone()),
                    );
                    state.telemetry.push_event(
                        EventLevel::Policy,
                        Some(req_id),
                        format!("#{req_id} BLOCKED MCP reverse RPC [{rule}]: {reason}"),
                    );
                    let err_body = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": {
                            "code": -32006,
                            "message": format!("Blocked by Aegis MCP Firewall [{rule}]: {reason}")
                        }
                    });
                    (
                        Bytes::from(err_body.to_string()),
                        0,
                        Some((rule, reason)),
                    )
                }
            }
        } else {
            (raw_resp, 0, None)
        };

    let (final_status, phase, err_msg) = if let Some((rule, reason)) = blocked_reverse {
        (
            StatusCode::FORBIDDEN,
            RequestPhase::Rejected,
            Some(format!("[{rule}] {reason}")),
        )
    } else if status.is_success() {
        (status, RequestPhase::Completed, None)
    } else {
        (
            status,
            RequestPhase::Error,
            Some(format!("MCP upstream returned HTTP {}", status.as_u16())),
        )
    };

    state.telemetry.finish_request(
        req_id,
        final_status.as_u16(),
        phase,
        0,
        0,
        0,
        0,
        Some(upstream_start.elapsed().as_millis() as u64),
        ingress_start.elapsed().as_millis() as u64,
        None,
        None,
        err_msg,
    );

    let mut resp = Response::new(Body::from(final_bytes));
    *resp.status_mut() = final_status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(sid_hdr) = resp_session_hdr {
        resp.headers_mut().insert("mcp-session-id", sid_hdr);
    }
    attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
    resp
}
