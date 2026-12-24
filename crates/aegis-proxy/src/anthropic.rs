use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{
    EntityKind, GatewayMode, MtlsPeerIdentity, Priority, SemanticReport, TeamPolicyConfig,
};
use aegis_telemetry::{
    EventLevel, RedactionSummary, RequestPhase, TraceDiffRecord, resolve_local_tcp_peer,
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
    parse_mode_header, policy_blocked_error, reject_ingress_policy, resolve_identity_fast,
    resolve_session_id, scope_session_with_engagement, truncate_preview,
};
use crate::scheduler::SchedulerError;

/// Anthropic Messages API adapter (`POST /v1/messages`) with full Tier-0 anonymization,
/// BLAKE3 span cache, Vault RAM rehydration (SSE & non-stream), Hybrid sovereign routing,
/// and deterministic IFC / Lethal Trifecta enforcement over `tool_result` and `tool_use` blocks.
pub async fn handle_anthropic_messages(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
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
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!(
                "RPM limit ({rpm}/min) exceeded for user '{}' on /v1/messages — retry after {retry_after}s",
                identity.user
            ),
        );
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

    let model = payload
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("claude-default")
        .to_string();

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

    let mut modified_payload = false;
    if let Some(cap) = key_max_tokens_cap
        && let Some(obj) = payload.as_object_mut()
    {
        let requested = obj.get("max_tokens").and_then(Value::as_u64);
        if requested.is_none_or(|r| r > cap as u64) {
            obj.insert("max_tokens".to_string(), json!(cap));
            modified_payload = true;
        }
    }

    let mut tier0_us: u64 = 0;
    let mut vault_us: u64 = 0;
    let mut redaction_summaries: Vec<RedactionSummary> = Vec::new();
    let mut detected_kinds: Vec<EntityKind> = Vec::new();
    let capture_trace = state.config.telemetry.inspect_local;
    let mut orig_parts = Vec::new();
    let mut anon_parts = Vec::new();
    let do_anonymize = matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid);

    let mut policy_block: Option<(String, String, String)> = None;

    // Inspect inline Anthropic `{"type": "document", "source": {"type": "base64", ...}}` attachments via aegis-dlp
    if let Err((rule, reason)) = crate::dlp_guard::inspect_inline_attachments(
        &state,
        &session_id,
        &payload,
        team_policy.as_ref(),
    )
    .await
    {
        let req_id = state.telemetry.next_request_id();
        state.telemetry.record_policy_block(false);
        state.telemetry.push_event(
            EventLevel::Policy,
            Some(req_id),
            format!("#{req_id} BLOCKED Anthropic document attachment [{rule}]: {reason}"),
        );
        return policy_blocked_error(rule, &reason, "deny");
    }

    // Helper closure via function call to process a single text field
    if let Some(sys) = payload.get_mut("system") {
        match sys {
            Value::String(s) => {
                if let Err(err) = process_text_field(
                    &state,
                    &session_id,
                    "system",
                    None,
                    None,
                    team_policy.as_ref(),
                    s,
                    do_anonymize,
                    capture_trace,
                    &mut tier0_us,
                    &mut vault_us,
                    &mut redaction_summaries,
                    &mut detected_kinds,
                    &mut orig_parts,
                    &mut anon_parts,
                    &mut policy_block,
                    &mut modified_payload,
                )
                .await
                {
                    return json_error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("anonymizer fail-closed error: {err}"),
                    );
                }
            }
            Value::Array(blocks) => {
                for blk in blocks.iter_mut() {
                    if blk.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(Value::String(s)) = blk.get_mut("text")
                        && let Err(err) = process_text_field(
                            &state,
                            &session_id,
                            "system",
                            None,
                            None,
                            team_policy.as_ref(),
                            s,
                            do_anonymize,
                            capture_trace,
                            &mut tier0_us,
                            &mut vault_us,
                            &mut redaction_summaries,
                            &mut detected_kinds,
                            &mut orig_parts,
                            &mut anon_parts,
                            &mut policy_block,
                            &mut modified_payload,
                        )
                        .await
                    {
                        return json_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            format!("anonymizer fail-closed error: {err}"),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    let mut last_user_goal: Option<String> = None;
    if let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) {
        for msg in messages.iter_mut() {
            let role = msg
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();

            if let Some(content_val) = msg.get_mut("content") {
                match content_val {
                    Value::String(s) => {
                        if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                            last_user_goal = Some(s.clone());
                        }
                        if let Err(err) = process_text_field(
                            &state,
                            &session_id,
                            &role,
                            None,
                            None,
                            team_policy.as_ref(),
                            s,
                            do_anonymize,
                            capture_trace,
                            &mut tier0_us,
                            &mut vault_us,
                            &mut redaction_summaries,
                            &mut detected_kinds,
                            &mut orig_parts,
                            &mut anon_parts,
                            &mut policy_block,
                            &mut modified_payload,
                        )
                        .await
                        {
                            return json_error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                format!("anonymizer fail-closed error: {err}"),
                            );
                        }
                    }
                    Value::Array(blocks) => {
                        for blk in blocks.iter_mut() {
                            let btype = blk
                                .get("type")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            match btype.as_str() {
                                "text" => {
                                    if let Some(Value::String(s)) = blk.get_mut("text") {
                                        if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                                            last_user_goal = Some(s.clone());
                                        }
                                        if let Err(err) = process_text_field(
                                            &state,
                                            &session_id,
                                            &role,
                                            None,
                                            None,
                                            team_policy.as_ref(),
                                            s,
                                            do_anonymize,
                                            capture_trace,
                                            &mut tier0_us,
                                            &mut vault_us,
                                            &mut redaction_summaries,
                                            &mut detected_kinds,
                                            &mut orig_parts,
                                            &mut anon_parts,
                                            &mut policy_block,
                                            &mut modified_payload,
                                        )
                                        .await
                                        {
                                            return json_error(
                                                StatusCode::SERVICE_UNAVAILABLE,
                                                format!("anonymizer fail-closed error: {err}"),
                                            );
                                        }
                                    }
                                }
                                "tool_result" => {
                                    let tool_use_id = blk
                                        .get("tool_use_id")
                                        .and_then(Value::as_str)
                                        .map(ToString::to_string);
                                    if let Some(tr_content) = blk.get_mut("content") {
                                        match tr_content {
                                            Value::String(s) => {
                                                if let Err(err) = process_text_field(
                                                    &state,
                                                    &session_id,
                                                    "tool_result",
                                                    tool_use_id.as_deref(),
                                                    last_user_goal.as_deref(),
                                                    team_policy.as_ref(),
                                                    s,
                                                    do_anonymize,
                                                    capture_trace,
                                                    &mut tier0_us,
                                                    &mut vault_us,
                                                    &mut redaction_summaries,
                                                    &mut detected_kinds,
                                                    &mut orig_parts,
                                                    &mut anon_parts,
                                                    &mut policy_block,
                                                    &mut modified_payload,
                                                )
                                                .await
                                                {
                                                    return json_error(
                                                        StatusCode::SERVICE_UNAVAILABLE,
                                                        format!(
                                                            "anonymizer fail-closed error: {err}"
                                                        ),
                                                    );
                                                }
                                            }
                                            Value::Array(sub_blocks) => {
                                                for sb in sub_blocks.iter_mut() {
                                                    if sb.get("type").and_then(Value::as_str)
                                                        == Some("text")
                                                        && let Some(Value::String(s)) =
                                                            sb.get_mut("text")
                                                        && let Err(err) = process_text_field(
                                                            &state,
                                                            &session_id,
                                                            "tool_result",
                                                            tool_use_id.as_deref(),
                                                            last_user_goal.as_deref(),
                                                            team_policy.as_ref(),
                                                            s,
                                                            do_anonymize,
                                                            capture_trace,
                                                            &mut tier0_us,
                                                            &mut vault_us,
                                                            &mut redaction_summaries,
                                                            &mut detected_kinds,
                                                            &mut orig_parts,
                                                            &mut anon_parts,
                                                            &mut policy_block,
                                                            &mut modified_payload,
                                                        )
                                                        .await
                                                    {
                                                        return json_error(
                                                            StatusCode::SERVICE_UNAVAILABLE,
                                                            format!(
                                                                "anonymizer fail-closed error: {err}"
                                                            ),
                                                        );
                                                    }
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(block) = policy_block {
        let blocked_trace = if capture_trace {
            Some(TraceDiffRecord {
                request_id: 0,
                mode: effective_mode.clone(),
                session_id: session_id.clone(),
                tier0_us,
                vault_us,
                original_prompt: truncate_preview(orig_parts.join("\n"), 16 * 1024),
                anonymized_prompt: truncate_preview(anon_parts.join("\n"), 16 * 1024),
                raw_llm_output: format!("[BLOCKED BEFORE UPSTREAM] [{}] {}", block.1, block.2),
                rehydrated_output: format!("[BLOCKED BEFORE UPSTREAM] [{}] {}", block.1, block.2),
                redactions: redaction_summaries.clone(),
            })
        } else {
            None
        };
        return reject_ingress_policy(
            &state,
            &identity,
            &model,
            effective_mode,
            priority,
            stream,
            ingress_start,
            tier0_us,
            vault_us,
            redaction_summaries.len() as u32,
            engagement_id.clone(),
            block,
            blocked_trace,
        );
    }

    // Resolve upstream + Hybrid sovereign diversion
    let (resolved_up_name, resolved_up_cfg) = state.config.resolve_upstream(&model);
    let mut upstream_name = resolved_up_name.to_string();
    let mut upstream_cfg = resolved_up_cfg;
    let mut hybrid_diverted_reason: Option<String> = None;

    if effective_mode == GatewayMode::Hybrid
        && upstream_name != state.config.routing.local_upstream
        && let Some(trigger_kind) = detected_kinds
            .iter()
            .find(|k| {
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
            "hybrid-divert (/v1/messages): {:?} detected -> diverted {} -> {}",
            trigger_kind, prev_up, upstream_name
        ));
    }

    let forward_body = if modified_payload {
        match serde_json::to_vec(&payload) {
            Ok(v) => Bytes::from(v),
            Err(err) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("failed to serialize payload: {err}"),
                );
            }
        }
    } else {
        body_bytes
    };

    let upstream_url = format!("{}/v1/messages", upstream_cfg.base_url.trim_end_matches('/'));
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

    if capture_trace {
        state.telemetry.record_trace_prompt(TraceDiffRecord {
            request_id: req_id,
            mode: effective_mode.clone(),
            session_id: session_id.clone(),
            tier0_us,
            vault_us,
            original_prompt: truncate_preview(orig_parts.join("\n"), 16 * 1024),
            anonymized_prompt: truncate_preview(anon_parts.join("\n"), 16 * 1024),
            raw_llm_output: String::new(),
            rehydrated_output: String::new(),
            redactions: redaction_summaries.clone(),
        });
    }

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

    let anthropic_ver = headers
        .get("anthropic-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("2023-06-01");
    req_builder = req_builder.header("anthropic-version", anthropic_ver);

    if let Some(beta) = headers.get("anthropic-beta") {
        req_builder = req_builder.header("anthropic-beta", beta);
    }
    if let Some(ref key) = upstream_api_key {
        req_builder = req_builder.header("x-api-key", key);
    } else if let Some(x_key) = headers.get("x-api-key") {
        req_builder = req_builder.header("x-api-key", x_key);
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

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let resp_content_type = upstream_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json"));

    let rehydrate_pairs = if do_anonymize {
        state
            .vault
            .session_rehydration_pairs(&session_id)
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let is_sse = stream
        && status.is_success()
        && resp_content_type
            .to_str()
            .is_ok_and(|ct| ct.contains("text/event-stream"));

    if is_sse {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Result<Bytes, std::io::Error>>();
        let telemetry = Arc::clone(&state.telemetry);
        let policy = Arc::clone(&state.policy);
        let session_for_stream = session_id.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let mut pipe = AnthropicSsePipe::new(rehydrate_pairs, capture_trace);
            let mut byte_stream = upstream_resp.bytes_stream();
            let mut first_token_at: Option<Instant> = None;
            let mut stream_err: Option<String> = None;
            let mut stream_blocked: Option<(String, String)> = None;

            while let Some(chunk_res) = byte_stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        if first_token_at.is_none() {
                            first_token_at = Some(Instant::now());
                        }
                        match pipe.process_chunk(&chunk, &policy, &session_for_stream) {
                            Ok(out_bytes) => {
                                if !out_bytes.is_empty() && tx.send(Ok(out_bytes)).is_err() {
                                    break;
                                }
                            }
                            Err((rule, reason)) => {
                                let is_trifecta = rule == "ifc:lethal_trifecta";
                                telemetry.record_policy_block(is_trifecta);
                                telemetry.set_request_policy(
                                    req_id,
                                    "deny".to_string(),
                                    Some(rule.clone()),
                                );
                                telemetry.push_event(
                                    EventLevel::Policy,
                                    Some(req_id),
                                    format!(
                                        "#{req_id} BLOCKED Anthropic streamed tool_use [{rule}]: {reason}"
                                    ),
                                );
                                let err_frame = format!(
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
                                let _ = tx.send(Ok(Bytes::from(err_frame)));
                                stream_blocked = Some((rule, reason));
                                break;
                            }
                        }
                    }
                    Err(err) => {
                        stream_err = Some(err.to_string());
                        let _ = tx.send(Err(std::io::Error::other(err.to_string())));
                        break;
                    }
                }
            }

            if stream_blocked.is_none() {
                let tail = pipe.finish();
                if !tail.is_empty() {
                    let _ = tx.send(Ok(tail));
                }
            }

            if capture_trace {
                telemetry.update_trace_response(
                    req_id,
                    pipe.raw_capture,
                    pipe.rehydrated_capture,
                );
            }

            let ttft_ms =
                first_token_at.map(|ft| ft.duration_since(upstream_start).as_millis() as u64);
            let (final_status, phase, final_err) = if let Some((rule, reason)) = stream_blocked {
                (
                    StatusCode::FORBIDDEN.as_u16(),
                    RequestPhase::Rejected,
                    Some(format!("[{rule}] {reason}")),
                )
            } else if stream_err.is_some() {
                (status.as_u16(), RequestPhase::Error, stream_err)
            } else {
                (status.as_u16(), RequestPhase::Completed, None)
            };

            telemetry.finish_request(
                req_id,
                final_status,
                phase,
                pipe.input_tokens,
                pipe.output_tokens,
                0,
                pipe.output_tokens,
                ttft_ms,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                final_err,
            );
        });

        let body = Body::from_stream(UnboundedReceiverStream::new(rx));
        let mut resp = Response::new(body);
        *resp.status_mut() = status;
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/event-stream"),
        );
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
        return resp;
    }

    // Non-streaming Anthropic response
    let raw_resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            drop(permit);
            let msg = format!("failed reading Anthropic upstream response: {err}");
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

    let guard = if status.is_success() {
        rehydrate_and_guard_anthropic_json(
            &raw_resp_bytes,
            &state,
            &session_id,
            !rehydrate_pairs.is_empty(),
        )
    } else {
        AnthropicGuardResult {
            bytes: raw_resp_bytes,
            raw_capture: String::new(),
            rehydrated_capture: String::new(),
            policy_block: None,
            input_tokens: 0,
            output_tokens: 0,
        }
    };
    let final_resp_bytes = guard.bytes;
    let raw_text = guard.raw_capture;
    let rehydrated_text = guard.rehydrated_capture;
    let tool_block = guard.policy_block;
    let in_toks = guard.input_tokens;
    let out_toks = guard.output_tokens;

    if let Some((decision_label, rule, reason)) = tool_block {
        let is_trifecta = rule == "ifc:lethal_trifecta";
        state.telemetry.record_policy_block(is_trifecta);
        state
            .telemetry
            .set_request_policy(req_id, decision_label.clone(), Some(rule.clone()));
        state.telemetry.push_event(
            EventLevel::Policy,
            Some(req_id),
            format!("#{req_id} BLOCKED Anthropic tool_use [{rule}]: {reason}"),
        );
        state.telemetry.finish_request(
            req_id,
            StatusCode::FORBIDDEN.as_u16(),
            RequestPhase::Rejected,
            in_toks,
            out_toks,
            0,
            out_toks,
            Some(upstream_start.elapsed().as_millis() as u64),
            ingress_start.elapsed().as_millis() as u64,
            None,
            None,
            Some(format!("[{rule}] {reason}")),
        );
        return policy_blocked_error(&rule, &reason, &decision_label);
    }

    if capture_trace {
        state
            .telemetry
            .update_trace_response(req_id, raw_text, rehydrated_text);
    }

    if let Some(ref team) = identity.team {
        state
            .team_budgets
            .record_tokens(team, in_toks.saturating_add(out_toks));
    }

    state.telemetry.finish_request(
        req_id,
        status.as_u16(),
        if status.is_success() {
            RequestPhase::Completed
        } else {
            RequestPhase::Error
        },
        in_toks,
        out_toks,
        0,
        out_toks,
        Some(upstream_start.elapsed().as_millis() as u64),
        ingress_start.elapsed().as_millis() as u64,
        None,
        None,
        if status.is_success() {
            None
        } else {
            Some(format!("upstream returned HTTP {}", status.as_u16()))
        },
    );

    let mut resp = Response::new(Body::from(final_resp_bytes));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, resp_content_type);
    attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
    resp
}

#[allow(clippy::too_many_arguments)]
async fn process_text_field(
    state: &GatewayState,
    session_id: &str,
    role: &str,
    source_name: Option<&str>,
    user_goal: Option<&str>,
    team_policy: Option<&TeamPolicyConfig>,
    s: &mut String,
    do_anonymize: bool,
    capture_trace: bool,
    tier0_us: &mut u64,
    vault_us: &mut u64,
    redactions: &mut Vec<RedactionSummary>,
    detected_kinds: &mut Vec<EntityKind>,
    orig_parts: &mut Vec<String>,
    anon_parts: &mut Vec<String>,
    policy_block: &mut Option<(String, String, String)>,
    modified_payload: &mut bool,
) -> anyhow::Result<()> {
    if capture_trace {
        orig_parts.push(format!("[{role}] {s}"));
    }
    let is_tool_role =
        role.eq_ignore_ascii_case("tool") || role.eq_ignore_ascii_case("tool_result");
    let (analysis, cache_hit, t0_u, t1_u) = if is_tool_role {
        state
            .span_cache
            .analyze_pairwise_cached(
                &state.current_tier0(),
                state.semantic.as_ref(),
                user_goal,
                s,
                state.config.semantic.fail_closed_on_error,
            )
            .await?
    } else {
        state
            .span_cache
            .analyze_cached(
                &state.current_tier0(),
                state.semantic.as_ref(),
                s,
                state.config.semantic.fail_closed_on_error,
            )
            .await?
    };
    *tier0_us += t0_u + t1_u;
    state.telemetry.record_cache_lookup(cache_hit);

    let msg_kinds: Vec<EntityKind> = analysis.spans.iter().map(|sp| sp.kind).collect();
    let sem_rep = SemanticReport {
        spans: Vec::new(),
        injection_score: analysis.injection_score,
        tool_poisoning_score: analysis.tool_poisoning_score,
        inference_us: t1_u,
    };
    let verdict = state.policy.evaluate_ingress_with_team(
        session_id,
        role,
        source_name,
        s,
        &msg_kinds,
        if state.semantic.is_active()
            || analysis.injection_score > 0.0
            || analysis.tool_poisoning_score > 0.0
        {
            Some(&sem_rep)
        } else {
            None
        },
        team_policy,
    );
    if verdict.decision.is_blocking() && policy_block.is_none() {
        *policy_block = Some((
            verdict.decision.label().to_string(),
            verdict.decision.rule().unwrap_or("policy").to_string(),
            verdict.decision.reason().unwrap_or("blocked").to_string(),
        ));
    }

    if do_anonymize && !analysis.spans.is_empty() {
        let tv = Instant::now();
        let (anon, recs) = state.vault.anonymize_text(session_id, s, &analysis.spans)?;
        *vault_us += tv.elapsed().as_micros() as u64;
        for r in recs {
            detected_kinds.push(r.kind);
            redactions.push(RedactionSummary {
                kind: format!("{:?}", r.kind),
                placeholder: r.placeholder,
                source: r.source,
                original_len: r.original_len,
            });
        }
        *s = anon;
        *modified_payload = true;
    }

    if capture_trace {
        anon_parts.push(format!("[{role}] {s}"));
    }
    Ok(())
}

struct AnthropicGuardResult {
    bytes: Bytes,
    raw_capture: String,
    rehydrated_capture: String,
    policy_block: Option<(String, String, String)>,
    input_tokens: u64,
    output_tokens: u64,
}

fn rehydrate_and_guard_anthropic_json(
    raw_bytes: &[u8],
    state: &GatewayState,
    session_id: &str,
    do_rehydrate: bool,
) -> AnthropicGuardResult {
    let Ok(mut val) = serde_json::from_slice::<Value>(raw_bytes) else {
        return AnthropicGuardResult {
            bytes: Bytes::copy_from_slice(raw_bytes),
            raw_capture: String::new(),
            rehydrated_capture: String::new(),
            policy_block: None,
            input_tokens: 0,
            output_tokens: 0,
        };
    };

    let in_toks = val
        .get("usage")
        .and_then(|u| u.get("input_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let out_toks = val
        .get("usage")
        .and_then(|u| u.get("output_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut raw_capture = String::new();
    let mut reh_capture = String::new();
    let mut modified = false;
    let mut policy_block: Option<(String, String, String)> = None;

    if let Some(blocks) = val.get_mut("content").and_then(Value::as_array_mut) {
        for blk in blocks.iter_mut() {
            let btype = blk
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            match btype.as_str() {
                "text" => {
                    if let Some(Value::String(text)) = blk.get_mut("text") {
                        raw_capture.push_str(text);
                        if do_rehydrate
                            && let Ok(restored) = state.vault.rehydrate_text(session_id, text)
                            && restored != *text
                        {
                            *text = restored;
                            modified = true;
                        }
                        reh_capture.push_str(text);
                    }
                }
                "thinking" => {
                    if do_rehydrate
                        && let Some(Value::String(th)) = blk.get_mut("thinking")
                        && let Ok(restored) = state.vault.rehydrate_text(session_id, th)
                        && restored != *th
                    {
                        *th = restored;
                        modified = true;
                    }
                }
                "tool_use" => {
                    let name = blk
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let mut input_str = blk
                        .get("input")
                        .map(Value::to_string)
                        .unwrap_or_else(|| "{}".to_string());
                    if do_rehydrate
                        && let Ok(restored) = state.vault.rehydrate_text(session_id, &input_str)
                        && restored != input_str
                    {
                        if let Ok(re_json) = serde_json::from_str::<Value>(&restored)
                            && let Some(obj) = blk.as_object_mut()
                        {
                            obj.insert("input".to_string(), re_json);
                            modified = true;
                        }
                        input_str = restored;
                    }
                    if !name.is_empty() {
                        let v = state
                            .policy
                            .evaluate_tool_call(session_id, &name, &input_str);
                        if v.decision.is_blocking() && policy_block.is_none() {
                            policy_block = Some((
                                v.decision.label().to_string(),
                                v.decision.rule().unwrap_or("policy").to_string(),
                                v.decision.reason().unwrap_or("blocked").to_string(),
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let bytes = if modified {
        serde_json::to_vec(&val)
            .map(Bytes::from)
            .unwrap_or_else(|_| Bytes::copy_from_slice(raw_bytes))
    } else {
        Bytes::copy_from_slice(raw_bytes)
    };
    AnthropicGuardResult {
        bytes,
        raw_capture,
        rehydrated_capture: reh_capture,
        policy_block,
        input_tokens: in_toks,
        output_tokens: out_toks,
    }
}

const MAX_ANTHROPIC_SSE_LINE_BYTES: usize = 1024 * 1024;
const MAX_ANTHROPIC_CAPTURE_BYTES: usize = 32 * 1024;

struct AnthropicSsePipe {
    line_buf: Vec<u8>,
    rehydrator: Option<StreamRehydrator>,
    capture: bool,
    raw_capture: String,
    rehydrated_capture: String,
    input_tokens: u64,
    output_tokens: u64,
}

impl AnthropicSsePipe {
    fn new(pairs: Vec<(String, Zeroizing<String>)>, capture: bool) -> Self {
        let rehydrator = if pairs.is_empty() {
            None
        } else {
            Some(StreamRehydrator::new(pairs))
        };
        Self {
            line_buf: Vec::with_capacity(512),
            rehydrator,
            capture,
            raw_capture: String::new(),
            rehydrated_capture: String::new(),
            input_tokens: 0,
            output_tokens: 0,
        }
    }

    fn process_chunk(
        &mut self,
        chunk: &[u8],
        policy: &aegis_policy::PolicyEngine,
        session_id: &str,
    ) -> Result<Bytes, (String, String)> {
        let mut out = Vec::with_capacity(chunk.len() + 64);

        for &b in chunk {
            if b == b'\n' {
                let raw_line = std::mem::take(&mut self.line_buf);
                self.transform_line(&raw_line, policy, session_id, &mut out)?;
            } else if b != b'\r' {
                self.line_buf.push(b);
                if self.line_buf.len() >= MAX_ANTHROPIC_SSE_LINE_BYTES {
                    let oversized = std::mem::take(&mut self.line_buf);
                    out.extend_from_slice(&oversized);
                }
            }
        }

        Ok(Bytes::from(out))
    }

    fn transform_line(
        &mut self,
        raw_line: &[u8],
        policy: &aegis_policy::PolicyEngine,
        session_id: &str,
        out: &mut Vec<u8>,
    ) -> Result<(), (String, String)> {
        let Ok(line) = std::str::from_utf8(raw_line) else {
            out.extend_from_slice(raw_line);
            out.push(b'\n');
            return Ok(());
        };

        if let Some(data_raw) = line.strip_prefix("data:") {
            let data = data_raw.trim();
            if let Ok(mut val) = serde_json::from_str::<Value>(data) {
                let ev_type = val
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();

                match ev_type.as_str() {
                    "message_start" => {
                        if let Some(it) = val
                            .pointer("/message/usage/input_tokens")
                            .and_then(Value::as_u64)
                        {
                            self.input_tokens = it;
                        }
                    }
                    "message_delta" => {
                        if let Some(ot) = val
                            .pointer("/usage/output_tokens")
                            .and_then(Value::as_u64)
                        {
                            self.output_tokens = ot;
                        }
                    }
                    "content_block_start" => {
                        if val.pointer("/content_block/type").and_then(Value::as_str)
                            == Some("tool_use")
                            && let Some(name) =
                                val.pointer("/content_block/name").and_then(Value::as_str)
                        {
                            let v = policy.evaluate_tool_call(session_id, name, "{}");
                            if v.decision.is_blocking() {
                                return Err((
                                    v.decision.rule().unwrap_or("policy").to_string(),
                                    v.decision.reason().unwrap_or("blocked").to_string(),
                                ));
                            }
                        }
                    }
                    "content_block_delta" => {
                        if let Some(delta) = val.get_mut("delta").and_then(Value::as_object_mut)
                            && let Some(Value::String(txt)) = delta.get_mut("text")
                        {
                            if self.capture && self.raw_capture.len() < MAX_ANTHROPIC_CAPTURE_BYTES {
                                self.raw_capture.push_str(txt);
                            }
                            if let Some(ref mut reh) = self.rehydrator {
                                let replaced = reh.push(txt);
                                if self.capture
                                    && self.rehydrated_capture.len() < MAX_ANTHROPIC_CAPTURE_BYTES
                                {
                                    self.rehydrated_capture.push_str(&replaced);
                                }
                                *txt = replaced;
                            } else if self.capture
                                && self.rehydrated_capture.len() < MAX_ANTHROPIC_CAPTURE_BYTES
                            {
                                self.rehydrated_capture.push_str(txt);
                            }
                            out.extend_from_slice(b"data: ");
                            out.extend_from_slice(val.to_string().as_bytes());
                            out.push(b'\n');
                            return Ok(());
                        }
                    }
                    "content_block_stop" => {
                        if let Some(ref mut reh) = self.rehydrator {
                            let flushed = reh.flush();
                            if !flushed.is_empty() {
                                if self.capture
                                    && self.rehydrated_capture.len() < MAX_ANTHROPIC_CAPTURE_BYTES
                                {
                                    self.rehydrated_capture.push_str(&flushed);
                                }
                                let flush_ev = json!({
                                    "type": "content_block_delta",
                                    "index": val.get("index").cloned().unwrap_or_else(|| json!(0)),
                                    "delta": { "type": "text_delta", "text": flushed }
                                });
                                out.extend_from_slice(b"event: content_block_delta\ndata: ");
                                out.extend_from_slice(flush_ev.to_string().as_bytes());
                                out.extend_from_slice(b"\n\n");
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        out.extend_from_slice(raw_line);
        out.push(b'\n');
        Ok(())
    }

    fn finish(&mut self) -> Bytes {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            out.extend_from_slice(&self.line_buf);
            self.line_buf.clear();
        }
        Bytes::from(out)
    }
}
