use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{
    EntityKind, GatewayMode, MtlsPeerIdentity, Priority, SemanticReport, TeamPolicyConfig,
    UpstreamProvider,
};
use aegis_telemetry::{
    AlertEvent, EventLevel, RedactionSummary, RequestPhase, TraceDiffRecord,
    resolve_local_tcp_peer,
};
use aegis_vault::StreamRehydrator;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio_stream::wrappers::UnboundedReceiverStream;
use zeroize::Zeroizing;

use crate::GatewayState;
use crate::completions::{
    attach_aegis_headers, enforce_team_ingress_policy, extract_engagement_id, json_error,
    parse_mode_header, policy_blocked_error, resolve_identity_fast, resolve_session_id,
    scope_session_with_engagement, truncate_preview,
};
use crate::dlp_guard::{inspect_inline_attachments, is_session_tainted, session_known_values};
use crate::output_guard::apply_output_guard;
use crate::scheduler::SchedulerError;
use crate::sse_rehydrate::MAX_SSE_LINE_BYTES;

pub async fn handle_openai_responses(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    handle_openai_responses_with_override(state, peer_addr, mtls, headers, body_bytes, None, None)
        .await
}

pub(crate) async fn handle_openai_responses_with_override(
    state: Arc<GatewayState>,
    peer_addr: SocketAddr,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
    model_override: Option<String>,
    azure_api_version: Option<String>,
) -> Response {
    let ingress_start = Instant::now();

    let (identity, needs_async_peer_lookup, key_priority, key_max_tokens_cap, key_rpm_limit) =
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

    let mut payload: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(err) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("invalid JSON body: {err}"),
            );
        }
    };

    let model = model_override.clone().unwrap_or_else(|| {
        payload
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string()
    });
    let stream = payload
        .get("stream")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let priority = headers
        .get("x-gw-priority")
        .and_then(|v| v.to_str().ok())
        .and_then(Priority::from_header_str)
        .unwrap_or(key_priority);

    let requested_mode = headers
        .get("x-gw-mode")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_mode_header)
        .unwrap_or_else(|| state.config.routing.default_mode.clone());

    let (effective_mode, team_policy) =
        match enforce_team_ingress_policy(&state, &identity, &model, requested_mode) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let engagement_id = match extract_engagement_id(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let session_id = scope_session_with_engagement(
        resolve_session_id(&headers, &identity, &payload),
        engagement_id.as_deref(),
    );
    if let Some(ref ha) = state.ha_sync {
        ha.pull_vault_if_missing(&state.vault, &session_id).await;
    }

    // Inspect inline document attachments (`input_file` / base64 docs) via aegis-dlp
    if let Err((rule, reason)) =
        inspect_inline_attachments(&state, &session_id, &payload, team_policy.as_ref()).await
    {
        let req_id = state.telemetry.next_request_id();
        record_blocked_response(
            &state,
            req_id,
            &identity,
            &model,
            priority,
            effective_mode,
            stream,
            ingress_start,
            rule,
            &reason,
        );
        return policy_blocked_error(rule, &reason, "deny");
    }

    let mut modified_payload = false;
    if let Some(cap) = key_max_tokens_cap
        && let Some(obj) = payload.as_object_mut()
    {
        let requested = obj
            .get("max_output_tokens")
            .and_then(Value::as_u64)
            .unwrap_or(u64::MAX);
        if requested > cap as u64 {
            obj.insert("max_output_tokens".to_string(), json!(cap));
            modified_payload = true;
        }
    }

    // 1. Inspect tool declarations (denied_tools + Tier-1 Head-3 tool poisoning)
    if let Some(tools) = payload.get("tools").and_then(Value::as_array) {
        for tool in tools {
            let name = tool
                .get("name")
                .or_else(|| tool.pointer("/function/name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !name.is_empty()
                && let Some(ref tp) = team_policy
                && tp.is_tool_denied(name)
            {
                let req_id = state.telemetry.next_request_id();
                record_blocked_response(
                    &state,
                    req_id,
                    &identity,
                    &model,
                    priority,
                    effective_mode.clone(),
                    stream,
                    ingress_start,
                    "team_policy:denied_tool",
                    &format!("tool '{name}' is denied by team policy"),
                );
                return policy_blocked_error(
                    "team_policy:denied_tool",
                    &format!("tool '{name}' is denied by team policy"),
                    "deny",
                );
            }
            let desc = tool
                .get("description")
                .or_else(|| tool.pointer("/function/description"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !desc.is_empty() {
                let tier0 = state.current_tier0();
                let fail_closed = state.config.semantic.fail_closed_on_error;
                if let Ok((cached, _, _, _)) = state
                    .span_cache
                    .analyze_cached(&tier0, state.semantic.as_ref(), desc, fail_closed)
                    .await
                    && cached.tool_poisoning_score
                        >= state.policy.config().tool_poisoning_block_threshold
                {
                    let req_id = state.telemetry.next_request_id();
                    let reason = format!(
                        "responses tool '{name}' description flagged as tool poisoning ({:.2})",
                        cached.tool_poisoning_score
                    );
                    record_blocked_response(
                        &state,
                        req_id,
                        &identity,
                        &model,
                        priority,
                        effective_mode.clone(),
                        stream,
                        ingress_start,
                        "tier1:tool_poisoning",
                        &reason,
                    );
                    return policy_blocked_error("tier1:tool_poisoning", &reason, "deny");
                }
            }
        }
    }

    // 2. Inspect & anonymize `instructions` and `input` (string or item array)
    let capture_trace = state.config.telemetry.inspect_local;
    let original_preview = if capture_trace {
        extract_responses_preview(&payload)
    } else {
        String::new()
    };

    let mut redaction_summaries: Vec<RedactionSummary> = Vec::new();
    let mut detected_kinds: Vec<EntityKind> = Vec::new();
    let mut tier0_us: u64 = 0;
    let mut vault_us: u64 = 0;
    let do_anonymize = matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid);

    match inspect_and_anonymize_responses_payload(
        &state,
        &session_id,
        &mut payload,
        do_anonymize,
        team_policy.as_ref(),
        &mut redaction_summaries,
        &mut detected_kinds,
        &mut tier0_us,
        &mut vault_us,
    )
    .await
    {
        Ok(changed) => {
            if changed {
                modified_payload = true;
            }
        }
        Err((rule, reason, decision)) => {
            let req_id = state.telemetry.next_request_id();
            record_blocked_response(
                &state,
                req_id,
                &identity,
                &model,
                priority,
                effective_mode,
                stream,
                ingress_start,
                &rule,
                &reason,
            );
            return policy_blocked_error(&rule, &reason, &decision);
        }
    }

    let anonymized_preview = if capture_trace {
        extract_responses_preview(&payload)
    } else {
        String::new()
    };

    if !redaction_summaries.is_empty()
        && let Some(ref ha) = state.ha_sync
    {
        ha.push_vault(&state.vault, &session_id, state.config.anonymizer.vault_ttl_secs)
            .await;
    }

    // 3. Resolve upstream + Hybrid diversion
    let (resolved_up_name, resolved_up_cfg) = state.config.resolve_upstream(&model);
    let mut upstream_name = resolved_up_name.to_string();
    let mut upstream_cfg = resolved_up_cfg;
    let mut hybrid_diverted_reason: Option<String> = None;

    if effective_mode == GatewayMode::Hybrid
        && upstream_name != state.config.routing.local_upstream
        && let Some(trigger_kind) = detected_kinds.iter().find(|k| {
            state.config.routing.local_only_entities.contains(k)
                || team_policy
                    .as_ref()
                    .is_some_and(|tp| tp.local_only_entities.contains(k))
        })
        && let Some(local_cfg) = state.config.upstreams.get(&state.config.routing.local_upstream)
    {
        let prev_up = upstream_name.clone();
        upstream_name = state.config.routing.local_upstream.clone();
        upstream_cfg = local_cfg;
        if let Some(local_model) = local_cfg.models.first()
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("model".to_string(), json!(local_model));
            modified_payload = true;
        }
        state.telemetry.record_hybrid_divert();
        hybrid_diverted_reason = Some(format!(
            "hybrid-divert(responses): {trigger_kind:?} detected -> diverted {prev_up} -> {upstream_name}"
        ));
    }

    let is_azure_upstream = upstream_cfg.provider == UpstreamProvider::AzureOpenAi;
    if !is_azure_upstream
        && model_override.is_some()
        && payload.get("model").and_then(Value::as_str).is_none()
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("model".to_string(), json!(model));
        modified_payload = true;
    }

    let forward_body = if modified_payload {
        match serde_json::to_vec(&payload) {
            Ok(v) => Bytes::from(v),
            Err(err) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to serialize responses payload: {err}"),
                );
            }
        }
    } else {
        body_bytes
    };

    let upstream_url = if is_azure_upstream {
        let deployment = upstream_cfg.resolve_azure_deployment(&model);
        let ver = upstream_cfg.effective_api_version(azure_api_version.as_deref());
        format!(
            "{}/openai/deployments/{deployment}/responses?api-version={ver}",
            upstream_cfg.base_url.trim_end_matches('/')
        )
    } else {
        format!(
            "{}/v1/responses",
            upstream_cfg.base_url.trim_end_matches('/')
        )
    };
    let upstream_api_key = upstream_cfg.resolved_api_key();
    let request_timeout = Duration::from_millis(upstream_cfg.request_timeout_ms);

    let req_id = state.telemetry.next_request_id();
    let overhead_us = ingress_start.elapsed().as_micros() as u64;
    let redacted_count = redaction_summaries.len() as u32;

    if let Some(reason) = hybrid_diverted_reason {
        state
            .telemetry
            .push_event(EventLevel::Policy, Some(req_id), format!("#{req_id} {reason}"));
    }

    state.telemetry.start_request(
        req_id,
        &identity,
        model.clone(),
        upstream_name.clone(),
        effective_mode.clone(),
        priority,
        stream,
        overhead_us,
        tier0_us,
        vault_us,
        redacted_count,
    );
    state
        .telemetry
        .set_request_engagement(req_id, engagement_id.clone());

    if needs_async_peer_lookup {
        let tel = Arc::clone(&state.telemetry);
        let data_local = state.data_local_addr;
        tokio::task::spawn_blocking(move || {
            if let Some(peer) = resolve_local_tcp_peer(peer_addr, data_local) {
                tel.enrich_local_peer(req_id, peer);
            }
        });
    }

    let scheduler = state
        .schedulers
        .get(&upstream_name)
        .expect("scheduler exists for configured upstream");
    let (permit, queue_wait_ms) = match scheduler.acquire(priority).await {
        Ok(ok) => ok,
        Err(err) => {
            let code = match err {
                SchedulerError::QueueFull(_) => StatusCode::TOO_MANY_REQUESTS,
                SchedulerError::QueueTimeout(_) => StatusCode::GATEWAY_TIMEOUT,
            };
            state.telemetry.finish_request(
                req_id,
                code.as_u16(),
                RequestPhase::Rejected,
                0,
                0,
                0,
                0,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                Some(err.to_string()),
            );
            return json_error(code, err.to_string());
        }
    };

    state.telemetry.mark_prefill(req_id, queue_wait_ms);
    let upstream_start = Instant::now();

    let mut req_builder = state
        .http_client
        .post(&upstream_url)
        .timeout(request_timeout)
        .header(header::CONTENT_TYPE, "application/json")
        .body(forward_body);

    if is_azure_upstream {
        if let Some(ref key) = upstream_api_key {
            req_builder = req_builder.header("api-key", key);
        }
    } else if let Some(ref key) = upstream_api_key {
        req_builder = req_builder.bearer_auth(key);
    } else if let Some(auth_hdr) = headers.get(header::AUTHORIZATION) {
        req_builder = req_builder.header(header::AUTHORIZATION, auth_hdr);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            drop(permit);
            let msg = format!("upstream '{upstream_name}' unreachable: {err}");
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

    let status = upstream_resp.status();
    let resp_headers = upstream_resp.headers().clone();
    let content_type = resp_headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let is_sse = stream && content_type.contains("text/event-stream");

    let do_rehydrate = matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid);

    // 4. Non-streaming response path
    if !is_sse {
        let bytes = match upstream_resp.bytes().await {
            Ok(b) => b,
            Err(err) => {
                drop(permit);
                let msg = format!("failed reading responses upstream body: {err}");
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
        drop(permit);

        let (pt, ct, rt, ot) = extract_responses_usage(&bytes);
        if let Some(ref team) = identity.team {
            state.team_budgets.record_tokens(team, pt + ct);
        }

        let (final_bytes, raw_out, reh_out, policy_block) =
            rehydrate_and_guard_responses_json(
                &bytes,
                &state,
                &session_id,
                do_rehydrate,
                team_policy.as_ref(),
            );

        if let Some((decision, rule, reason)) = policy_block {
            state.telemetry.record_policy_block(rule.contains("trifecta"));
            state.telemetry.push_event(
                EventLevel::Policy,
                Some(req_id),
                format!("#{req_id} BLOCKED responses tool_call [{rule}]: {reason}"),
            );
            state.telemetry.emit_alert(AlertEvent {
                event_kind: if rule.contains("trifecta") {
                    "lethal_trifecta".to_string()
                } else {
                    "tier1_attack_blocked".to_string()
                },
                severity: "critical".to_string(),
                title: format!("Responses tool call blocked ({rule})"),
                summary: reason.clone(),
                session_id: Some(session_id.clone()),
                actor: Some(identity.display_actor()),
                rule: Some(rule.clone()),
                target: Some(model.clone()),
                timestamp: chrono::Utc::now(),
            });
            state.telemetry.finish_request(
                req_id,
                StatusCode::FORBIDDEN.as_u16(),
                RequestPhase::Rejected,
                pt,
                ct,
                rt,
                ot,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                Some(format!("{rule}: {reason}")),
            );
            return policy_blocked_error(&rule, &reason, &decision);
        }

        if capture_trace {
            state.telemetry.record_trace_prompt(TraceDiffRecord {
                request_id: req_id,
                session_id: session_id.clone(),
                mode: effective_mode.clone(),
                tier0_us,
                vault_us,
                original_prompt: original_preview,
                anonymized_prompt: anonymized_preview,
                raw_llm_output: truncate_preview(raw_out, 16 * 1024),
                rehydrated_output: truncate_preview(reh_out, 16 * 1024),
                redactions: redaction_summaries,
            });
        }

        let total_ms = ingress_start.elapsed().as_millis() as u64;
        state.telemetry.finish_request(
            req_id,
            status.as_u16(),
            if status.is_success() {
                RequestPhase::Completed
            } else {
                RequestPhase::Error
            },
            pt,
            ct,
            rt,
            ot,
            Some(upstream_start.elapsed().as_millis() as u64),
            total_ms,
            None,
            None,
            if status.is_success() {
                None
            } else {
                Some(format!("upstream status {status}"))
            },
        );

        let resp = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(final_bytes))
            .unwrap_or_else(|_| {
                json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "response build error".to_string(),
                )
            });
        let mut resp = resp;
        attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
        return resp;
    }

    // 5. Streaming SSE path (`ResponsesSsePipe` with 1 MiB line cap + live IFC tool_call guard)
    let pairs = if do_rehydrate {
        state
            .vault
            .session_rehydration_pairs(&session_id)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut sse_pipe = ResponsesSsePipe::new(pairs, capture_trace);

    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
    let state_bg = Arc::clone(&state);
    let session_bg = session_id.clone();
    let identity_bg = identity.clone();
    let team_policy_bg = team_policy.clone();

    tokio::spawn(async move {
        let _permit = permit;
        let mut byte_stream = upstream_resp.bytes_stream();
        let mut ttft_ms: Option<u64> = None;
        let mut stream_err: Option<String> = None;

        while let Some(item) = byte_stream.next().await {
            match item {
                Ok(chunk) => {
                    if ttft_ms.is_none() && !chunk.is_empty() {
                        ttft_ms = Some(upstream_start.elapsed().as_millis() as u64);
                    }
                    match sse_pipe.process_chunk(
                        &chunk,
                        &state_bg.policy,
                        &session_bg,
                        team_policy_bg.as_ref(),
                    ) {
                        Ok(out) => {
                            if !out.is_empty() && tx.send(Ok(out)).is_err() {
                                break;
                            }
                        }
                        Err((rule, reason)) => {
                            state_bg
                                .telemetry
                                .record_policy_block(rule.contains("trifecta"));
                            state_bg.telemetry.push_event(
                                EventLevel::Policy,
                                Some(req_id),
                                format!("#{req_id} BLOCKED responses SSE tool_call [{rule}]: {reason}"),
                            );
                            let err_ev = format!(
                                "event: error\ndata: {}\n\n",
                                json!({
                                    "type": "error",
                                    "error": {
                                        "type": "aegis_policy_blocked",
                                        "rule": rule,
                                        "message": reason
                                    }
                                })
                            );
                            let _ = tx.send(Ok(Bytes::from(err_ev)));
                            stream_err = Some(format!("{rule}: {reason}"));
                            break;
                        }
                    }
                }
                Err(err) => {
                    stream_err = Some(format!("upstream stream error: {err}"));
                    break;
                }
            }
        }

        if stream_err.is_none() {
            let tail = sse_pipe.finish();
            if !tail.is_empty() {
                let _ = tx.send(Ok(tail));
            }
        }

        let pt = sse_pipe.input_tokens;
        let ct = sse_pipe.output_tokens;
        let rt = sse_pipe.reasoning_tokens;
        let ot = ct.saturating_sub(rt);
        if let Some(ref team) = identity_bg.team {
            state_bg.team_budgets.record_tokens(team, pt + ct);
        }

        if capture_trace {
            state_bg.telemetry.record_trace_prompt(TraceDiffRecord {
                request_id: req_id,
                session_id: session_bg,
                mode: effective_mode,
                tier0_us,
                vault_us,
                original_prompt: original_preview,
                anonymized_prompt: anonymized_preview,
                raw_llm_output: truncate_preview(sse_pipe.raw_capture, 16 * 1024),
                rehydrated_output: truncate_preview(sse_pipe.rehydrated_capture, 16 * 1024),
                redactions: redaction_summaries,
            });
        }

        state_bg.telemetry.finish_request(
            req_id,
            if stream_err.is_some() {
                StatusCode::FORBIDDEN.as_u16()
            } else {
                status.as_u16()
            },
            if stream_err.is_some() {
                RequestPhase::Rejected
            } else {
                RequestPhase::Completed
            },
            pt,
            ct,
            rt,
            ot,
            ttft_ms,
            ingress_start.elapsed().as_millis() as u64,
            None,
            None,
            stream_err,
        );
    });

    let body = Body::from_stream(UnboundedReceiverStream::new(rx));
    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(body)
        .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "stream error".to_string()));
    attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
    resp
}

#[allow(clippy::too_many_arguments)]
async fn inspect_and_anonymize_responses_payload(
    state: &GatewayState,
    session_id: &str,
    payload: &mut Value,
    do_anonymize: bool,
    team_policy: Option<&TeamPolicyConfig>,
    redaction_summaries: &mut Vec<RedactionSummary>,
    detected_kinds: &mut Vec<EntityKind>,
    tier0_us: &mut u64,
    vault_us: &mut u64,
) -> Result<bool, (String, String, String)> {
    let mut modified = false;

    // 1. Top-level `instructions` (system role)
    if let Some(instr) = payload
        .get("instructions")
        .and_then(Value::as_str)
        .map(ToString::to_string)
    {
        if let Some(new_str) = scan_and_optionally_anonymize(
            state,
            session_id,
            "system",
            None,
            None,
            team_policy,
            &instr,
            do_anonymize,
            redaction_summaries,
            detected_kinds,
            tier0_us,
            vault_us,
        )
        .await?
        {
            payload["instructions"] = Value::String(new_str);
            modified = true;
        }
    }

    // 2. `input` can be either a plain String or an array of structured items
    if let Some(s) = payload
        .get("input")
        .and_then(Value::as_str)
        .map(ToString::to_string)
    {
        if let Some(new_str) = scan_and_optionally_anonymize(
            state,
            session_id,
            "user",
            None,
            None,
            team_policy,
            &s,
            do_anonymize,
            redaction_summaries,
            detected_kinds,
            tier0_us,
            vault_us,
        )
        .await?
        {
            payload["input"] = Value::String(new_str);
            modified = true;
        }
        return Ok(modified);
    }

    let mut last_user_goal: Option<String> = None;
    if let Some(items) = payload.get_mut("input").and_then(Value::as_array_mut) {
        for item in items.iter_mut() {
            let item_type = item
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("message")
                .to_string();

            match item_type.as_str() {
                "function_call_output" => {
                    let call_id = item
                        .get("call_id")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    if let Some(out_str) = item
                        .get("output")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                    {
                        // CRITICAL IFC + Pairwise Task-Drift: `function_call_output` enters with role="tool"
                        if let Some(new_str) = scan_and_optionally_anonymize(
                            state,
                            session_id,
                            "tool",
                            call_id.as_deref(),
                            last_user_goal.as_deref(),
                            team_policy,
                            &out_str,
                            do_anonymize,
                            redaction_summaries,
                            detected_kinds,
                            tier0_us,
                            vault_us,
                        )
                        .await?
                        {
                            item["output"] = Value::String(new_str);
                            modified = true;
                        }
                    }
                }
                "function_call" => {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !name.is_empty()
                        && let Some(tp) = team_policy
                        && tp.is_tool_denied(&name)
                    {
                        return Err((
                            "team_policy:denied_tool".to_string(),
                            format!("tool '{name}' is denied by team policy"),
                            "deny".to_string(),
                        ));
                    }
                    if let Some(args) = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                    {
                        if let Some(new_str) = scan_and_optionally_anonymize(
                            state,
                            session_id,
                            "assistant",
                            Some(&name),
                            None,
                            team_policy,
                            &args,
                            do_anonymize,
                            redaction_summaries,
                            detected_kinds,
                            tier0_us,
                            vault_us,
                        )
                        .await?
                        {
                            item["arguments"] = Value::String(new_str);
                            modified = true;
                        }
                    }
                }
                _ => {
                    let role = item
                        .get("role")
                        .and_then(Value::as_str)
                        .unwrap_or("user")
                        .to_string();
                    if let Some(c_str) = item
                        .get("content")
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                    {
                        if role.eq_ignore_ascii_case("user") && !c_str.trim().is_empty() {
                            last_user_goal = Some(c_str.clone());
                        }
                        if let Some(new_str) = scan_and_optionally_anonymize(
                            state,
                            session_id,
                            &role,
                            None,
                            None,
                            team_policy,
                            &c_str,
                            do_anonymize,
                            redaction_summaries,
                            detected_kinds,
                            tier0_us,
                            vault_us,
                        )
                        .await?
                        {
                            item["content"] = Value::String(new_str);
                            modified = true;
                        }
                    } else if let Some(blocks) =
                        item.get_mut("content").and_then(Value::as_array_mut)
                    {
                        for blk in blocks.iter_mut() {
                            if let Some(txt) = blk
                                .get("text")
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                            {
                                if role.eq_ignore_ascii_case("user") && !txt.trim().is_empty() {
                                    last_user_goal = Some(txt.clone());
                                }
                                if let Some(new_str) = scan_and_optionally_anonymize(
                                    state,
                                    session_id,
                                    &role,
                                    None,
                                    None,
                                    team_policy,
                                    &txt,
                                    do_anonymize,
                                    redaction_summaries,
                                    detected_kinds,
                                    tier0_us,
                                    vault_us,
                                )
                                .await?
                                {
                                    blk["text"] = Value::String(new_str);
                                    modified = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(modified)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn scan_and_optionally_anonymize(
    state: &GatewayState,
    session_id: &str,
    role: &str,
    source_name: Option<&str>,
    user_goal: Option<&str>,
    team_policy: Option<&TeamPolicyConfig>,
    text: &str,
    do_anonymize: bool,
    redaction_summaries: &mut Vec<RedactionSummary>,
    detected_kinds: &mut Vec<EntityKind>,
    tier0_us: &mut u64,
    vault_us: &mut u64,
) -> Result<Option<String>, (String, String, String)> {
    let tier0 = state.current_tier0();
    let fail_closed = state.config.semantic.fail_closed_on_error;
    let is_tool_role =
        role.eq_ignore_ascii_case("tool") || role.eq_ignore_ascii_case("tool_result");
    let (cached, hit, t0_us, _t1_us) = if is_tool_role {
        state
            .span_cache
            .analyze_pairwise_cached(&tier0, state.semantic.as_ref(), user_goal, text, fail_closed)
            .await
    } else {
        state
            .span_cache
            .analyze_cached(&tier0, state.semantic.as_ref(), text, fail_closed)
            .await
    }
    .map_err(|e| {
        (
            "tier1:fail_closed_error".to_string(),
            format!("Tier-1 semantic inference failed (fail-closed): {e}"),
            "deny".to_string(),
        )
    })?;
    *tier0_us += t0_us;
    state.telemetry.record_cache_lookup(hit);

    let spans = cached.spans.as_ref();
    let kinds: Vec<EntityKind> = spans.iter().map(|s| s.kind).collect();
    for k in &kinds {
        if !detected_kinds.contains(k) {
            detected_kinds.push(*k);
        }
    }

    let sem_report = SemanticReport {
        spans: Vec::new(),
        injection_score: cached.injection_score,
        tool_poisoning_score: cached.tool_poisoning_score,
        inference_us: 0,
    };
    let sem_ref = if state.semantic.is_active()
        || cached.injection_score > 0.0
        || cached.tool_poisoning_score > 0.0
    {
        Some(&sem_report)
    } else {
        None
    };
    let verdict = state.policy.evaluate_ingress_with_team(
        session_id,
        role,
        source_name,
        text,
        &kinds,
        sem_ref,
        team_policy,
    );
    if verdict.decision.is_blocking() {
        return Err((
            verdict.decision.rule().unwrap_or("policy").to_string(),
            verdict
                .decision
                .reason()
                .unwrap_or("blocked by policy")
                .to_string(),
            verdict.decision.label().to_string(),
        ));
    }

    if !do_anonymize || spans.is_empty() {
        return Ok(None);
    }

    let tv = Instant::now();
    let (anon, records) = state
        .vault
        .anonymize_text(session_id, text, spans)
        .map_err(|e| {
            (
                "vault:error".to_string(),
                format!("vault anonymization failed: {e}"),
                "deny".to_string(),
            )
        })?;
    *vault_us += tv.elapsed().as_micros() as u64;

    for r in records {
        redaction_summaries.push(RedactionSummary {
            kind: format!("{:?}", r.kind),
            placeholder: r.placeholder,
            source: r.source,
            original_len: r.original_len,
        });
    }

    if anon != text {
        Ok(Some(anon))
    } else {
        Ok(None)
    }
}

fn rehydrate_and_guard_responses_json(
    raw_bytes: &[u8],
    state: &GatewayState,
    session_id: &str,
    do_rehydrate: bool,
    team_policy: Option<&TeamPolicyConfig>,
) -> (Bytes, String, String, Option<(String, String, String)>) {
    let Ok(mut val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return (
            Bytes::copy_from_slice(raw_bytes),
            String::new(),
            String::new(),
            None,
        );
    };

    let mut raw_cap = String::new();
    let mut reh_cap = String::new();
    let mut modified = false;
    let mut policy_block: Option<(String, String, String)> = None;

    let og_cfg = state.policy.config().output_guard;
    let og_tier0 = state.current_tier0();
    let og_known = session_known_values(state, session_id);
    let og_tainted = is_session_tainted(state, session_id);

    if let Some(outputs) = val.get_mut("output").and_then(Value::as_array_mut) {
        for item in outputs.iter_mut() {
            let item_type = item
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match item_type.as_str() {
                "message" => {
                    if let Some(blocks) = item.get_mut("content").and_then(Value::as_array_mut) {
                        for blk in blocks.iter_mut() {
                            if let Some(Value::String(txt)) = blk.get_mut("text") {
                                raw_cap.push_str(txt);
                                if do_rehydrate
                                    && let Ok(restored) =
                                        state.vault.rehydrate_text(session_id, txt)
                                    && restored != *txt
                                {
                                    *txt = restored;
                                    modified = true;
                                }
                                let og = apply_output_guard(
                                    txt,
                                    &og_cfg,
                                    &og_tier0,
                                    &og_known,
                                    og_tainted,
                                );
                                if let Some((rule, reason)) = og.blocked {
                                    policy_block =
                                        Some(("deny".to_string(), rule.to_string(), reason));
                                    break;
                                }
                                if og.modified {
                                    *txt = og.text;
                                    modified = true;
                                }
                                reh_cap.push_str(txt);
                            }
                        }
                    }
                }
                "reasoning" => {
                    if let Some(summary) = item.get_mut("summary").and_then(Value::as_array_mut) {
                        for blk in summary.iter_mut() {
                            if do_rehydrate
                                && let Some(Value::String(txt)) = blk.get_mut("text")
                                && let Ok(restored) = state.vault.rehydrate_text(session_id, txt)
                                && restored != *txt
                            {
                                *txt = restored;
                                modified = true;
                            }
                        }
                    }
                }
                "function_call" => {
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if do_rehydrate
                        && let Some(Value::String(args)) = item.get_mut("arguments")
                        && let Ok(restored) = state.vault.rehydrate_text(session_id, args)
                        && restored != *args
                    {
                        *args = restored;
                        modified = true;
                    }
                    let args_str = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !name.is_empty() {
                        if let Some(tp) = team_policy
                            && tp.is_tool_denied(&name)
                        {
                            policy_block = Some((
                                "deny".to_string(),
                                "team_policy:denied_tool".to_string(),
                                format!("tool '{name}' is denied by team security policy"),
                            ));
                            break;
                        }
                        let verdict =
                            state.policy.evaluate_tool_call(session_id, &name, args_str);
                        if verdict.decision.is_blocking() && policy_block.is_none() {
                            policy_block = Some((
                                verdict.decision.label().to_string(),
                                verdict.decision.rule().unwrap_or("policy").to_string(),
                                verdict.decision.reason().unwrap_or("blocked").to_string(),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Convenience field `output_text` if present
    if do_rehydrate
        && let Some(Value::String(ot)) = val.get_mut("output_text")
        && let Ok(restored) = state.vault.rehydrate_text(session_id, ot)
        && restored != *ot
    {
        *ot = restored;
        modified = true;
    }

    let out_bytes = if modified {
        serde_json::to_vec(&val)
            .map(Bytes::from)
            .unwrap_or_else(|_| Bytes::copy_from_slice(raw_bytes))
    } else {
        Bytes::copy_from_slice(raw_bytes)
    };
    (out_bytes, raw_cap, reh_cap, policy_block)
}

fn extract_responses_usage(bytes: &[u8]) -> (u64, u64, u64, u64) {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return (0, 0, 0, 0);
    };
    let Some(usage) = val.get("usage").and_then(Value::as_object) else {
        return (0, 0, 0, 0);
    };
    let pt = usage
        .get("input_tokens")
        .or_else(|| usage.get("prompt_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ct = usage
        .get("output_tokens")
        .or_else(|| usage.get("completion_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rt = usage
        .get("output_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (pt, ct, rt, ct.saturating_sub(rt))
}

fn extract_responses_preview(payload: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(instr) = payload.get("instructions").and_then(Value::as_str) {
        parts.push(format!("[system] {instr}"));
    }
    if let Some(s) = payload.get("input").and_then(Value::as_str) {
        parts.push(format!("[user] {s}"));
    } else if let Some(items) = payload.get("input").and_then(Value::as_array) {
        for it in items {
            let role = it
                .get("role")
                .or_else(|| it.get("type"))
                .and_then(Value::as_str)
                .unwrap_or("input");
            if let Some(c) = it.get("content").and_then(Value::as_str) {
                parts.push(format!("[{role}] {c}"));
            } else if let Some(o) = it.get("output").and_then(Value::as_str) {
                parts.push(format!("[{role}] {o}"));
            }
        }
    }
    truncate_preview(parts.join("\n"), 16 * 1024)
}

#[allow(clippy::too_many_arguments)]
fn record_blocked_response(
    state: &GatewayState,
    req_id: u64,
    identity: &aegis_core::ClientIdentity,
    model: &str,
    priority: Priority,
    mode: GatewayMode,
    stream: bool,
    ingress_start: Instant,
    rule: &str,
    reason: &str,
) {
    state.telemetry.record_policy_block(rule.contains("trifecta"));
    state.telemetry.push_event(
        EventLevel::Policy,
        Some(req_id),
        format!("#{req_id} BLOCKED responses ingress [{rule}]: {reason}"),
    );
    state.telemetry.start_request(
        req_id,
        identity,
        model.to_string(),
        "policy-guard".to_string(),
        mode,
        priority,
        stream,
        ingress_start.elapsed().as_micros() as u64,
        0,
        0,
        0,
    );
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
        Some(format!("{rule}: {reason}")),
    );
}

const MAX_RESPONSES_CAPTURE_BYTES: usize = 32 * 1024;

/// Stateful byte-buffered SSE transformer for OpenAI `/v1/responses` streams.
/// Enforces `MAX_SSE_LINE_BYTES` (1 MiB) anti-OOM ceiling, UTF-8 split safety,
/// live placeholder rehydration across split chunks, and Lethal Trifecta tool_call blocking.
pub struct ResponsesSsePipe {
    line_buf: Vec<u8>,
    entries: Vec<(String, Zeroizing<String>)>,
    text_reh: StreamRehydrator,
    reasoning_reh: StreamRehydrator,
    tool_rehs: HashMap<String, StreamRehydrator>,
    capture: bool,
    pub raw_capture: String,
    pub rehydrated_capture: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
}

impl ResponsesSsePipe {
    pub fn new(entries: Vec<(String, Zeroizing<String>)>, capture: bool) -> Self {
        let text_reh = StreamRehydrator::new(entries.clone());
        let reasoning_reh = StreamRehydrator::new(entries.clone());
        Self {
            line_buf: Vec::with_capacity(512),
            entries,
            text_reh,
            reasoning_reh,
            tool_rehs: HashMap::new(),
            capture,
            raw_capture: String::new(),
            rehydrated_capture: String::new(),
            input_tokens: 0,
            output_tokens: 0,
            reasoning_tokens: 0,
        }
    }

    pub fn buffered_len(&self) -> usize {
        self.line_buf.len()
    }

    pub fn process_chunk(
        &mut self,
        chunk: &[u8],
        policy: &aegis_policy::PolicyEngine,
        session_id: &str,
        team_policy: Option<&TeamPolicyConfig>,
    ) -> Result<Bytes, (String, String)> {
        let mut out = Vec::with_capacity(chunk.len() + 64);
        for &b in chunk {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                self.transform_line(&line, policy, session_id, team_policy, &mut out)?;
            } else if b != b'\r' {
                self.line_buf.push(b);
                if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                    let oversized = std::mem::take(&mut self.line_buf);
                    out.extend_from_slice(&oversized);
                }
            }
        }
        Ok(Bytes::from(out))
    }

    pub fn finish(&mut self) -> Bytes {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            out.extend_from_slice(&line);
            out.push(b'\n');
        }
        self.emit_flush_deltas(&mut out);
        Bytes::from(out)
    }

    fn transform_line(
        &mut self,
        raw_line: &[u8],
        policy: &aegis_policy::PolicyEngine,
        session_id: &str,
        team_policy: Option<&TeamPolicyConfig>,
        out: &mut Vec<u8>,
    ) -> Result<(), (String, String)> {
        if raw_line.is_empty() {
            out.push(b'\n');
            return Ok(());
        }
        let Ok(line) = std::str::from_utf8(raw_line) else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
            return Ok(());
        };
        let Some(data_raw) = line.trim().strip_prefix("data:") else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
            return Ok(());
        };
        let data = data_raw.trim();
        if data == "[DONE]" {
            self.emit_flush_deltas(out);
            out.extend_from_slice(b"data: [DONE]\n");
            return Ok(());
        }
        let Ok(mut val) = serde_json::from_str::<Value>(data) else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
            return Ok(());
        };

        let ev_type = val
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        match ev_type.as_str() {
            "response.output_text.delta" => {
                if let Some(Value::String(delta)) = val.get_mut("delta") {
                    if self.capture && self.raw_capture.len() < MAX_RESPONSES_CAPTURE_BYTES {
                        self.raw_capture.push_str(delta);
                    }
                    if !self.entries.is_empty() {
                        let replaced = self.text_reh.push(delta);
                        if self.capture
                            && self.rehydrated_capture.len() < MAX_RESPONSES_CAPTURE_BYTES
                        {
                            self.rehydrated_capture.push_str(&replaced);
                        }
                        *delta = replaced;
                    } else if self.capture
                        && self.rehydrated_capture.len() < MAX_RESPONSES_CAPTURE_BYTES
                    {
                        self.rehydrated_capture.push_str(delta);
                    }
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(val.to_string().as_bytes());
                    out.push(b'\n');
                    return Ok(());
                }
            }
            "response.reasoning_summary_text.delta" => {
                if !self.entries.is_empty()
                    && let Some(Value::String(delta)) = val.get_mut("delta")
                {
                    *delta = self.reasoning_reh.push(delta);
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(val.to_string().as_bytes());
                    out.push(b'\n');
                    return Ok(());
                }
            }
            "response.function_call_arguments.delta" => {
                let key = val
                    .get("item_id")
                    .and_then(Value::as_str)
                    .unwrap_or("fc_0")
                    .to_string();
                if !self.entries.is_empty()
                    && let Some(Value::String(delta)) = val.get_mut("delta")
                {
                    let reh = self
                        .tool_rehs
                        .entry(key)
                        .or_insert_with(|| StreamRehydrator::new(self.entries.clone()));
                    *delta = reh.push(delta);
                    out.extend_from_slice(b"data: ");
                    out.extend_from_slice(val.to_string().as_bytes());
                    out.push(b'\n');
                    return Ok(());
                }
            }
            "response.output_item.added" => {
                if val.pointer("/item/type").and_then(Value::as_str) == Some("function_call")
                    && let Some(name) = val.pointer("/item/name").and_then(Value::as_str)
                {
                    if let Some(tp) = team_policy
                        && tp.is_tool_denied(name)
                    {
                        return Err((
                            "team_policy:denied_tool".to_string(),
                            format!("tool '{name}' is denied by team security policy"),
                        ));
                    }
                    let verdict = policy.evaluate_tool_call(session_id, name, "{}");
                    if verdict.decision.is_blocking() {
                        return Err((
                            verdict.decision.rule().unwrap_or("policy").to_string(),
                            verdict.decision.reason().unwrap_or("blocked").to_string(),
                        ));
                    }
                }
            }
            "response.output_text.done" => {
                self.emit_flush_deltas(out);
            }
            "response.completed" => {
                self.emit_flush_deltas(out);
                if let Some(usage) = val.pointer("/response/usage") {
                    self.input_tokens = usage
                        .get("input_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(self.input_tokens);
                    self.output_tokens = usage
                        .get("output_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(self.output_tokens);
                    self.reasoning_tokens = usage
                        .pointer("/output_tokens_details/reasoning_tokens")
                        .and_then(Value::as_u64)
                        .unwrap_or(self.reasoning_tokens);
                }
            }
            _ => {}
        }

        out.extend_from_slice(raw_line);
        out.push(b'\n');
        Ok(())
    }

    fn emit_flush_deltas(&mut self, out: &mut Vec<u8>) {
        if self.entries.is_empty() {
            return;
        }
        let rem_text = self.text_reh.flush();
        if !rem_text.is_empty() {
            if self.capture && self.rehydrated_capture.len() < MAX_RESPONSES_CAPTURE_BYTES {
                self.rehydrated_capture.push_str(&rem_text);
            }
            let ev = json!({
                "type": "response.output_text.delta",
                "delta": rem_text
            });
            out.extend_from_slice(b"event: response.output_text.delta\ndata: ");
            out.extend_from_slice(ev.to_string().as_bytes());
            out.extend_from_slice(b"\n\n");
        }
        let rem_reason = self.reasoning_reh.flush();
        if !rem_reason.is_empty() {
            let ev = json!({
                "type": "response.reasoning_summary_text.delta",
                "delta": rem_reason
            });
            out.extend_from_slice(b"event: response.reasoning_summary_text.delta\ndata: ");
            out.extend_from_slice(ev.to_string().as_bytes());
            out.extend_from_slice(b"\n\n");
        }
        for (item_id, reh) in &mut self.tool_rehs {
            let rem = reh.flush();
            if !rem.is_empty() {
                let ev = json!({
                    "type": "response.function_call_arguments.delta",
                    "item_id": item_id,
                    "delta": rem
                });
                out.extend_from_slice(b"event: response.function_call_arguments.delta\ndata: ");
                out.extend_from_slice(ev.to_string().as_bytes());
                out.extend_from_slice(b"\n\n");
            }
        }
    }
}
