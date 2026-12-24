use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{
    EntityKind, GatewayMode, MtlsPeerIdentity, Priority, ServerProfile, TeamPolicyConfig,
    UpstreamProvider,
};
use aegis_telemetry::{
    AlertEvent, EventLevel, RedactionSummary, RequestPhase, TraceDiffRecord,
    resolve_local_tcp_peer,
};
use aegis_vault::StreamRehydrator;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::wrappers::UnboundedReceiverStream;
use zeroize::Zeroizing;

use crate::GatewayState;
use crate::azure::is_safe_azure_segment;
use crate::completions::{
    attach_aegis_headers, enforce_team_ingress_policy, extract_engagement_id, json_error,
    parse_mode_header, policy_blocked_error, resolve_identity_fast, resolve_session_id,
    scope_session_with_engagement, truncate_preview,
};
use crate::dlp_guard::{inspect_inline_attachments, is_session_tainted, session_known_values};
use crate::output_guard::apply_output_guard;
use crate::responses::scan_and_optionally_anonymize;
use crate::scheduler::SchedulerError;
use crate::sse_rehydrate::MAX_SSE_LINE_BYTES;

#[derive(Debug, Deserialize, Default)]
pub struct GeminiQuery {
    pub alt: Option<String>,
    pub key: Option<String>,
}

/// Native Google Gemini / Vertex AI endpoint:
/// `POST /v1beta/models/{model}:generateContent`
/// `POST /v1beta/models/{model}:streamGenerateContent?alt=sse`
/// (and `/v1/models/{model}:...`)
pub async fn handle_gemini_generate(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    Path(model_action): Path<String>,
    Query(query): Query<GeminiQuery>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let ingress_start = Instant::now();

    // Reject `?key=...` in production profile to prevent secret leakage into HTTP access logs
    if state.config.server.profile == ServerProfile::Production
        && query.key.as_deref().is_some_and(|k| !k.trim().is_empty())
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "query parameter `?key=` is forbidden in production; pass credentials via `x-goog-api-key` or `Authorization: Bearer` header".to_string(),
        );
    }

    let Some((model_raw, action)) = model_action.rsplit_once(':') else {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Gemini model action '{model_action}' (expected '<model>:generateContent' or '<model>:streamGenerateContent')"),
        );
    };
    if !is_safe_azure_segment(model_raw) {
        return json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid Gemini model name: '{model_raw}'"),
        );
    }
    let stream = match action {
        "generateContent" => false,
        "streamGenerateContent" => true,
        other => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!("unsupported Gemini action ':{other}'"),
            );
        }
    };
    let model = model_raw.to_string();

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

    // Inspect inline document attachments (`inlineData` base64 docs) via aegis-dlp
    if let Err((rule, reason)) =
        inspect_inline_attachments(&state, &session_id, &payload, team_policy.as_ref()).await
    {
        let req_id = state.telemetry.next_request_id();
        record_blocked_gemini(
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
        let gc = obj
            .entry("generationConfig")
            .or_insert_with(|| json!({}));
        if let Some(gc_obj) = gc.as_object_mut() {
            let requested = gc_obj
                .get("maxOutputTokens")
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX);
            if requested > cap as u64 {
                gc_obj.insert("maxOutputTokens".to_string(), json!(cap));
                modified_payload = true;
            }
        }
    }

    // 1. Inspect `tools[].functionDeclarations[]` (team.denied_tools + Tier-1 Head-3 tool poisoning)
    if let Some(tools) = payload.get("tools").and_then(Value::as_array) {
        for tool_group in tools {
            if let Some(decls) = tool_group
                .get("functionDeclarations")
                .or_else(|| tool_group.get("function_declarations"))
                .and_then(Value::as_array)
            {
                for decl in decls {
                    let name = decl.get("name").and_then(Value::as_str).unwrap_or("");
                    if !name.is_empty()
                        && let Some(ref tp) = team_policy
                        && tp.is_tool_denied(name)
                    {
                        let req_id = state.telemetry.next_request_id();
                        record_blocked_gemini(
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
                    let desc = decl
                        .get("description")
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
                                "Gemini functionDeclaration '{name}' flagged as tool poisoning ({:.2})",
                                cached.tool_poisoning_score
                            );
                            record_blocked_gemini(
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
        }
    }

    // 2. Inspect & anonymize `systemInstruction` and `contents[].parts[]`
    let capture_trace = state.config.telemetry.inspect_local;
    let original_preview = if capture_trace {
        extract_gemini_preview(&payload)
    } else {
        String::new()
    };

    let mut redaction_summaries: Vec<RedactionSummary> = Vec::new();
    let mut detected_kinds: Vec<EntityKind> = Vec::new();
    let mut tier0_us: u64 = 0;
    let mut vault_us: u64 = 0;
    let do_anonymize = matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid);

    match inspect_and_anonymize_gemini_payload(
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
            record_blocked_gemini(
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
        extract_gemini_preview(&payload)
    } else {
        String::new()
    };

    if !redaction_summaries.is_empty()
        && let Some(ref ha) = state.ha_sync
    {
        ha.push_vault(&state.vault, &session_id, state.config.anonymizer.vault_ttl_secs)
            .await;
    }

    // 3. Resolve upstream + Fail-Closed Hybrid check for Gemini protocol
    let (resolved_up_name, resolved_up_cfg) = state.config.resolve_upstream(&model);
    let mut upstream_name = resolved_up_name.to_string();
    let mut upstream_cfg = resolved_up_cfg;

    if effective_mode == GatewayMode::Hybrid
        && upstream_name != state.config.routing.local_upstream
        && let Some(trigger_kind) = detected_kinds.iter().find(|k| {
            state.config.routing.local_only_entities.contains(k)
                || team_policy
                    .as_ref()
                    .is_some_and(|tp| tp.local_only_entities.contains(k))
        })
    {
        match state.config.upstreams.get(&state.config.routing.local_upstream) {
            Some(local_cfg) if local_cfg.provider == UpstreamProvider::Gemini => {
                upstream_name = state.config.routing.local_upstream.clone();
                upstream_cfg = local_cfg;
                state.telemetry.record_hybrid_divert();
            }
            _ => {
                // Fail-closed: never send local_only entities to cloud Gemini when local upstream does not speak Gemini
                let req_id = state.telemetry.next_request_id();
                let reason = format!(
                    "local-only entity {trigger_kind:?} detected in hybrid mode on Gemini endpoint, but local_upstream '{}' is not a Gemini provider (fail-closed)",
                    state.config.routing.local_upstream
                );
                record_blocked_gemini(
                    &state,
                    req_id,
                    &identity,
                    &model,
                    priority,
                    effective_mode,
                    stream,
                    ingress_start,
                    "hybrid:local_only_provider_mismatch",
                    &reason,
                );
                return policy_blocked_error(
                    "hybrid:local_only_provider_mismatch",
                    &reason,
                    "deny",
                );
            }
        }
    }

    let forward_body = if modified_payload {
        match serde_json::to_vec(&payload) {
            Ok(v) => Bytes::from(v),
            Err(err) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to serialize Gemini payload: {err}"),
                );
            }
        }
    } else {
        body_bytes
    };

    let alt_suffix = if stream {
        let alt = query.alt.as_deref().unwrap_or("sse");
        format!("?alt={alt}")
    } else {
        String::new()
    };
    let upstream_url = format!(
        "{}/v1beta/models/{model}:{action}{alt_suffix}",
        upstream_cfg.base_url.trim_end_matches('/')
    );
    let upstream_api_key = upstream_cfg.resolved_api_key();
    let request_timeout = Duration::from_millis(upstream_cfg.request_timeout_ms);

    let req_id = state.telemetry.next_request_id();
    let overhead_us = ingress_start.elapsed().as_micros() as u64;
    let redacted_count = redaction_summaries.len() as u32;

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

    // Vertex AI endpoints authenticate with OAuth Bearer; Gemini Developer API uses `x-goog-api-key`
    let is_vertex = upstream_cfg.base_url.contains("aiplatform.googleapis.com");
    if let Some(ref key) = upstream_api_key {
        if is_vertex {
            req_builder = req_builder.bearer_auth(key);
        } else {
            req_builder = req_builder.header("x-goog-api-key", key);
        }
    }

    let upstream_resp = match req_builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            drop(permit);
            let msg = format!("Gemini upstream '{upstream_name}' unreachable: {err}");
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
    let content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json")
        .to_string();
    let is_sse = stream && content_type.contains("text/event-stream");
    let do_rehydrate = matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid);

    // 4. Non-streaming Gemini response
    if !is_sse {
        let bytes = match upstream_resp.bytes().await {
            Ok(b) => b,
            Err(err) => {
                drop(permit);
                let msg = format!("failed reading Gemini upstream body: {err}");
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

        let (pt, ct, rt, ot) = extract_gemini_usage(&bytes);
        if let Some(ref team) = identity.team {
            state.team_budgets.record_tokens(team, pt + ct);
        }

        let (final_bytes, raw_out, reh_out, policy_block) = rehydrate_and_guard_gemini_json(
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
                format!("#{req_id} BLOCKED Gemini functionCall [{rule}]: {reason}"),
            );
            state.telemetry.emit_alert(AlertEvent {
                event_kind: if rule.contains("trifecta") {
                    "lethal_trifecta".to_string()
                } else {
                    "tier1_attack_blocked".to_string()
                },
                severity: "critical".to_string(),
                title: format!("Gemini functionCall blocked ({rule})"),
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
                mode: effective_mode,
                tier0_us,
                vault_us,
                original_prompt: original_preview,
                anonymized_prompt: anonymized_preview,
                raw_llm_output: truncate_preview(raw_out, 16 * 1024),
                rehydrated_output: truncate_preview(reh_out, 16 * 1024),
                redactions: redaction_summaries,
            });
        }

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
            ingress_start.elapsed().as_millis() as u64,
            None,
            None,
            if status.is_success() {
                None
            } else {
                Some(format!("upstream status {status}"))
            },
        );

        let mut resp = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(final_bytes))
            .unwrap_or_else(|_| json_error(StatusCode::INTERNAL_SERVER_ERROR, "response build error".to_string()));
        attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
        return resp;
    }

    // 5. Streaming Gemini SSE path (`GeminiSsePipe` with 1 MiB line cap + live IFC functionCall guard)
    let pairs = if do_rehydrate {
        state
            .vault
            .session_rehydration_pairs(&session_id)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut sse_pipe = GeminiSsePipe::new(pairs, capture_trace);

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
                                format!("#{req_id} BLOCKED Gemini SSE functionCall [{rule}]: {reason}"),
                            );
                            let err_ev = format!(
                                "data: {}\n\n",
                                json!({
                                    "error": {
                                        "code": 403,
                                        "status": "PERMISSION_DENIED",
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
                    stream_err = Some(format!("Gemini upstream stream error: {err}"));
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

        let pt = sse_pipe.prompt_tokens;
        let ct = sse_pipe.candidates_tokens;
        let rt = sse_pipe.thoughts_tokens;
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
async fn inspect_and_anonymize_gemini_payload(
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

    // 1. `systemInstruction` / `system_instruction`
    for key in ["systemInstruction", "system_instruction"] {
        if let Some(parts) = payload
            .get_mut(key)
            .and_then(|v| v.get_mut("parts"))
            .and_then(Value::as_array_mut)
        {
            for part in parts.iter_mut() {
                if let Some(txt) = part
                    .get("text")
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
                        &txt,
                        do_anonymize,
                        redaction_summaries,
                        detected_kinds,
                        tier0_us,
                        vault_us,
                    )
                    .await?
                    {
                        part["text"] = Value::String(new_str);
                        modified = true;
                    }
                }
            }
        }
    }

    // 2. `contents[].parts[]` (`text` + `functionResponse.response` as Untrusted tool with Pairwise Task-Drift!)
    let mut last_user_goal: Option<String> = None;
    if let Some(contents) = payload.get_mut("contents").and_then(Value::as_array_mut) {
        for content in contents.iter_mut() {
            let role = content
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();
            if let Some(parts) = content.get_mut("parts").and_then(Value::as_array_mut) {
                for part in parts.iter_mut() {
                    if let Some(txt) = part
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
                            part["text"] = Value::String(new_str);
                            modified = true;
                        }
                    }

                    // CRITICAL IFC + Pairwise: `functionResponse` enters as role="tool" -> arms Untrusted!
                    for fr_key in ["functionResponse", "function_response"] {
                        if let Some(fr) = part.get_mut(fr_key) {
                            let fn_name = fr
                                .get("name")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            if let Some(resp_val) = fr.get_mut("response") {
                                if walk_and_anonymize_json_value(
                                    state,
                                    session_id,
                                    "tool",
                                    fn_name.as_deref(),
                                    last_user_goal.as_deref(),
                                    team_policy,
                                    resp_val,
                                    do_anonymize,
                                    redaction_summaries,
                                    detected_kinds,
                                    tier0_us,
                                    vault_us,
                                    0,
                                )
                                .await?
                                {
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
fn walk_and_anonymize_json_value<'a>(
    state: &'a GatewayState,
    session_id: &'a str,
    role: &'a str,
    source_name: Option<&'a str>,
    user_goal: Option<&'a str>,
    team_policy: Option<&'a TeamPolicyConfig>,
    val: &'a mut Value,
    do_anonymize: bool,
    redaction_summaries: &'a mut Vec<RedactionSummary>,
    detected_kinds: &'a mut Vec<EntityKind>,
    tier0_us: &'a mut u64,
    vault_us: &'a mut u64,
    depth: usize,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<bool, (String, String, String)>> + Send + 'a>,
> {
    Box::pin(async move {
        if depth > 16 {
            return Ok(false);
        }
        match val {
            Value::String(s) => {
                let copy = s.clone();
                if let Some(new_str) = scan_and_optionally_anonymize(
                    state,
                    session_id,
                    role,
                    source_name,
                    user_goal,
                    team_policy,
                    &copy,
                    do_anonymize,
                    redaction_summaries,
                    detected_kinds,
                    tier0_us,
                    vault_us,
                )
                .await?
                {
                    *s = new_str;
                    return Ok(true);
                }
                Ok(false)
            }
            Value::Array(arr) => {
                let mut changed = false;
                for item in arr.iter_mut() {
                    if walk_and_anonymize_json_value(
                        state,
                        session_id,
                        role,
                        source_name,
                        user_goal,
                        team_policy,
                        item,
                        do_anonymize,
                        redaction_summaries,
                        detected_kinds,
                        tier0_us,
                        vault_us,
                        depth + 1,
                    )
                    .await?
                    {
                        changed = true;
                    }
                }
                Ok(changed)
            }
            Value::Object(map) => {
                let mut changed = false;
                for (_, v) in map.iter_mut() {
                    if walk_and_anonymize_json_value(
                        state,
                        session_id,
                        role,
                        source_name,
                        user_goal,
                        team_policy,
                        v,
                        do_anonymize,
                        redaction_summaries,
                        detected_kinds,
                        tier0_us,
                        vault_us,
                        depth + 1,
                    )
                    .await?
                    {
                        changed = true;
                    }
                }
                Ok(changed)
            }
            _ => Ok(false),
        }
    })
}

fn rehydrate_json_value_recursive(
    val: &mut Value,
    state: &GatewayState,
    session_id: &str,
    depth: usize,
) -> bool {
    if depth > 16 {
        return false;
    }
    match val {
        Value::String(s) => {
            if let Ok(restored) = state.vault.rehydrate_text(session_id, s)
                && restored != *s
            {
                *s = restored;
                return true;
            }
            false
        }
        Value::Array(arr) => {
            let mut changed = false;
            for item in arr.iter_mut() {
                if rehydrate_json_value_recursive(item, state, session_id, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        Value::Object(map) => {
            let mut changed = false;
            for (_, v) in map.iter_mut() {
                if rehydrate_json_value_recursive(v, state, session_id, depth + 1) {
                    changed = true;
                }
            }
            changed
        }
        _ => false,
    }
}

fn rehydrate_and_guard_gemini_json(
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

    if let Some(cands) = val.get_mut("candidates").and_then(Value::as_array_mut) {
        for cand in cands.iter_mut() {
            if let Some(parts) = cand
                .get_mut("content")
                .and_then(|c| c.get_mut("parts"))
                .and_then(Value::as_array_mut)
            {
                for part in parts.iter_mut() {
                    if let Some(Value::String(txt)) = part.get_mut("text") {
                        raw_cap.push_str(txt);
                        if do_rehydrate
                            && let Ok(restored) = state.vault.rehydrate_text(session_id, txt)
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
                            policy_block = Some(("deny".to_string(), rule.to_string(), reason));
                            break;
                        }
                        if og.modified {
                            *txt = og.text;
                            modified = true;
                        }
                        reh_cap.push_str(txt);
                    }
                    for fc_key in ["functionCall", "function_call"] {
                        if let Some(fc) = part.get_mut(fc_key) {
                            let name = fc
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if do_rehydrate
                                && let Some(args) = fc.get_mut("args")
                                && rehydrate_json_value_recursive(args, state, session_id, 0)
                            {
                                modified = true;
                            }
                            let args_json = fc
                                .get("args")
                                .map(Value::to_string)
                                .unwrap_or_else(|| "{}".to_string());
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
                                    state
                                        .policy
                                        .evaluate_tool_call(session_id, &name, &args_json);
                                if verdict.decision.is_blocking() && policy_block.is_none() {
                                    policy_block = Some((
                                        verdict.decision.label().to_string(),
                                        verdict.decision.rule().unwrap_or("policy").to_string(),
                                        verdict.decision.reason().unwrap_or("blocked").to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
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

fn extract_gemini_usage(bytes: &[u8]) -> (u64, u64, u64, u64) {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return (0, 0, 0, 0);
    };
    let Some(u) = val.get("usageMetadata").and_then(Value::as_object) else {
        return (0, 0, 0, 0);
    };
    let pt = u.get("promptTokenCount").and_then(Value::as_u64).unwrap_or(0);
    let ct = u
        .get("candidatesTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rt = u
        .get("thoughtsTokenCount")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (pt, ct + rt, rt, ct)
}

fn extract_gemini_preview(payload: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(contents) = payload.get("contents").and_then(Value::as_array) {
        for c in contents {
            let role = c.get("role").and_then(Value::as_str).unwrap_or("user");
            if let Some(ps) = c.get("parts").and_then(Value::as_array) {
                for p in ps {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        parts.push(format!("[{role}] {t}"));
                    }
                }
            }
        }
    }
    truncate_preview(parts.join("\n"), 16 * 1024)
}

#[allow(clippy::too_many_arguments)]
fn record_blocked_gemini(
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
        format!("#{req_id} BLOCKED Gemini ingress [{rule}]: {reason}"),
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

const MAX_GEMINI_CAPTURE_BYTES: usize = 32 * 1024;

/// Stateful byte-buffered SSE transformer for Google Gemini `:streamGenerateContent?alt=sse`.
/// Enforces `MAX_SSE_LINE_BYTES` (1 MiB) ceiling, UTF-8 chunk split safety, split-placeholder
/// rehydration across `candidates[].content.parts[].text`, and live Lethal Trifecta blocking on `functionCall`.
pub struct GeminiSsePipe {
    line_buf: Vec<u8>,
    entries: Vec<(String, Zeroizing<String>)>,
    text_reh: StreamRehydrator,
    capture: bool,
    pub raw_capture: String,
    pub rehydrated_capture: String,
    pub prompt_tokens: u64,
    pub candidates_tokens: u64,
    pub thoughts_tokens: u64,
}

impl GeminiSsePipe {
    pub fn new(entries: Vec<(String, Zeroizing<String>)>, capture: bool) -> Self {
        let text_reh = StreamRehydrator::new(entries.clone());
        Self {
            line_buf: Vec::with_capacity(512),
            entries,
            text_reh,
            capture,
            raw_capture: String::new(),
            rehydrated_capture: String::new(),
            prompt_tokens: 0,
            candidates_tokens: 0,
            thoughts_tokens: 0,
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
        self.emit_flush(&mut out);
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
        let Ok(mut val) = serde_json::from_str::<Value>(data) else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
            return Ok(());
        };

        if let Some(u) = val.get("usageMetadata") {
            self.prompt_tokens = u
                .get("promptTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(self.prompt_tokens);
            let cand_t = u
                .get("candidatesTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let thought_t = u
                .get("thoughtsTokenCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if cand_t + thought_t > 0 {
                self.candidates_tokens = cand_t + thought_t;
                self.thoughts_tokens = thought_t;
            }
        }

        let mut modified = false;
        let mut should_flush = false;

        if let Some(cands) = val.get_mut("candidates").and_then(Value::as_array_mut) {
            for cand in cands.iter_mut() {
                if cand
                    .get("finishReason")
                    .is_some_and(|v| !v.is_null() && v.as_str() != Some(""))
                {
                    should_flush = true;
                }
                if let Some(parts) = cand
                    .get_mut("content")
                    .and_then(|c| c.get_mut("parts"))
                    .and_then(Value::as_array_mut)
                {
                    for part in parts.iter_mut() {
                        if let Some(Value::String(txt)) = part.get_mut("text") {
                            if self.capture && self.raw_capture.len() < MAX_GEMINI_CAPTURE_BYTES {
                                self.raw_capture.push_str(txt);
                            }
                            if !self.entries.is_empty() {
                                let replaced = self.text_reh.push(txt);
                                if self.capture
                                    && self.rehydrated_capture.len() < MAX_GEMINI_CAPTURE_BYTES
                                {
                                    self.rehydrated_capture.push_str(&replaced);
                                }
                                if replaced != *txt {
                                    *txt = replaced;
                                    modified = true;
                                }
                            } else if self.capture
                                && self.rehydrated_capture.len() < MAX_GEMINI_CAPTURE_BYTES
                            {
                                self.rehydrated_capture.push_str(txt);
                            }
                        }
                        for fc_key in ["functionCall", "function_call"] {
                            if let Some(fc) = part.get(fc_key)
                                && let Some(name) = fc.get("name").and_then(Value::as_str)
                            {
                                if let Some(tp) = team_policy
                                    && tp.is_tool_denied(name)
                                {
                                    return Err((
                                        "team_policy:denied_tool".to_string(),
                                        format!("tool '{name}' is denied by team security policy"),
                                    ));
                                }
                                let args_json = fc
                                    .get("args")
                                    .map(Value::to_string)
                                    .unwrap_or_else(|| "{}".to_string());
                                let verdict =
                                    policy.evaluate_tool_call(session_id, name, &args_json);
                                if verdict.decision.is_blocking() {
                                    return Err((
                                        verdict.decision.rule().unwrap_or("policy").to_string(),
                                        verdict.decision.reason().unwrap_or("blocked").to_string(),
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        if modified {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(val.to_string().as_bytes());
            out.push(b'\n');
        } else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
        }

        if should_flush {
            self.emit_flush(out);
        }
        Ok(())
    }

    fn emit_flush(&mut self, out: &mut Vec<u8>) {
        if self.entries.is_empty() {
            return;
        }
        let rem = self.text_reh.flush();
        if !rem.is_empty() {
            if self.capture && self.rehydrated_capture.len() < MAX_GEMINI_CAPTURE_BYTES {
                self.rehydrated_capture.push_str(&rem);
            }
            let ev = json!({
                "candidates": [{
                    "content": {
                        "role": "model",
                        "parts": [{ "text": rem }]
                    }
                }]
            });
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(ev.to_string().as_bytes());
            out.extend_from_slice(b"\n\n");
        }
    }
}
