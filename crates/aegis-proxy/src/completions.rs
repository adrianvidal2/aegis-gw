use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{
    AuthSource, ClientIdentity, EntityKind, GatewayMode, MtlsPeerIdentity, PolicyDecision, Priority,
    SemanticReport, TeamPolicyConfig, UpstreamProvider,
};
use aegis_telemetry::{
    AlertEvent, EventLevel, RedactionSummary, RequestPhase, TraceDiffRecord,
    lookup_cached_local_peer, resolve_local_tcp_peer,
};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::GatewayState;
use crate::dlp_guard::{inspect_inline_attachments, is_session_tainted, session_known_values};
use crate::oidc::OidcVerifier;
use crate::output_guard::apply_output_guard;
use crate::scheduler::SchedulerError;
use crate::sse_parser::SseStreamInspector;
use crate::sse_rehydrate::{SseOutputGuard, SseRehydratorPipe};

pub async fn handle_chat_completions(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    handle_chat_completions_with_override(state, peer_addr, mtls, headers, body_bytes, None, None)
        .await
}

pub(crate) async fn handle_chat_completions_with_override(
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

    // Enforce per-key RPM rate limit if configured
    if let Some(rpm) = key_rpm_limit
        && let Err(retry_after) = state.rpm_limiter.check_and_record(&identity.user, rpm)
    {
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!(
                "RPM limit ({rpm}/min) exceeded for user '{}' — retry after {retry_after}s",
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

    let model = model_override
        .clone()
        .unwrap_or_else(|| {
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

    // Priority: explicit header > API key default > Normal
    let priority = headers
        .get("x-gw-priority")
        .and_then(|v| v.to_str().ok())
        .and_then(Priority::from_header_str)
        .unwrap_or(key_priority);

    // Effective mode: X-GW-Mode header overrides default_mode, unless team policy forces a mode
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

    // Inspect inline document attachments (`input_file` / base64 docs) via aegis-dlp
    if let Err((rule, reason)) =
        inspect_inline_attachments(&state, &session_id, &payload, team_policy.as_ref()).await
    {
        let req_id = state.telemetry.next_request_id();
        state.telemetry.record_policy_block(false);
        state.telemetry.push_event(
            EventLevel::Policy,
            Some(req_id),
            format!("#{req_id} BLOCKED inline attachment [{rule}]: {reason}"),
        );
        return policy_blocked_error(rule, &reason, "deny");
    }

    // Enforce API key max_tokens cap if configured
    let mut modified_payload = false;
    if let Some(cap) = key_max_tokens_cap
        && let Some(obj) = payload.as_object_mut()
    {
        let requested = obj
            .get("max_tokens")
            .or_else(|| obj.get("max_completion_tokens"))
            .and_then(Value::as_u64);
        if requested.is_none_or(|r| r > cap as u64) {
            obj.insert("max_tokens".to_string(), json!(cap));
            modified_payload = true;
        }
    }

    // Tier 0 + Policy IFC + Vault Anonymization
    let mut tier0_us: u64 = 0;
    let mut vault_us: u64 = 0;
    let mut redaction_summaries: Vec<RedactionSummary> = Vec::new();
    let mut detected_kinds: Vec<EntityKind> = Vec::new();
    let capture_trace = state.config.telemetry.inspect_local;
    let mut original_prompt_preview = String::new();
    let mut anonymized_prompt_preview = String::new();

    if matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid) {
        if let Some(ref ha) = state.ha_sync {
            ha.pull_vault_if_missing(&state.vault, &session_id).await;
        }
        match anonymize_messages_payload(
            &state,
            &session_id,
            &mut payload,
            capture_trace,
            team_policy.as_ref(),
        )
        .await
        {
            Ok(outcome) => {
                tier0_us = outcome.tier0_us;
                vault_us = outcome.vault_us;
                if !outcome.redactions.is_empty() {
                    modified_payload = true;
                    if let Some(ref ha) = state.ha_sync {
                        ha.push_vault(&state.vault, &session_id, state.config.anonymizer.vault_ttl_secs)
                            .await;
                    }
                }
                redaction_summaries = outcome.redactions;
                detected_kinds = outcome.detected_kinds;
                original_prompt_preview = outcome.original_preview;
                anonymized_prompt_preview = outcome.anonymized_preview;
                if let Some(block) = outcome.policy_block {
                    let blocked_trace = if capture_trace {
                        Some(TraceDiffRecord {
                            request_id: 0,
                            mode: effective_mode.clone(),
                            session_id: session_id.clone(),
                            tier0_us,
                            vault_us,
                            original_prompt: original_prompt_preview,
                            anonymized_prompt: anonymized_prompt_preview,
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
            }
            Err(err) => {
                // Fail-closed: never send plaintext if anonymization fails
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("anonymizer fail-closed error: {err}"),
                );
            }
        }
    } else {
        match evaluate_passthrough_ingress(&state, &session_id, &payload, team_policy.as_ref())
            .await
        {
            Ok(Some(block)) => {
                let blocked_trace = if capture_trace {
                    let preview = extract_messages_preview(&payload);
                    Some(TraceDiffRecord {
                        request_id: 0,
                        mode: effective_mode.clone(),
                        session_id: session_id.clone(),
                        tier0_us: 0,
                        vault_us: 0,
                        original_prompt: preview.clone(),
                        anonymized_prompt: preview,
                        raw_llm_output: format!("[BLOCKED BEFORE UPSTREAM] [{}] {}", block.1, block.2),
                        rehydrated_output: format!("[BLOCKED BEFORE UPSTREAM] [{}] {}", block.1, block.2),
                        redactions: Vec::new(),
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
                    0,
                    0,
                    0,
                    engagement_id.clone(),
                    block,
                    blocked_trace,
                );
            }
            Ok(None) => {}
            Err(err) => {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    format!("semantic detector fail-closed error: {err}"),
                );
            }
        }
        if capture_trace {
            let preview = extract_messages_preview(&payload);
            original_prompt_preview = preview.clone();
            anonymized_prompt_preview = preview;
        }
    }

    // Resolve target upstream, applying Hybrid sovereign diversion when sensitive local_only entities appear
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
            "hybrid-divert: {:?} detected -> diverted {} -> {}",
            trigger_kind, prev_up, upstream_name
        ));
    }

    // Ensure stream_options.include_usage = true when streaming so TTFT/tok/s are exact
    if stream && state.config.telemetry.inject_stream_usage
        && let Some(obj) = payload.as_object_mut()
    {
        let so = obj.entry("stream_options").or_insert_with(|| json!({}));
        if let Some(so_obj) = so.as_object_mut()
            && !so_obj.contains_key("include_usage")
        {
            so_obj.insert("include_usage".to_string(), json!(true));
            modified_payload = true;
        }
    }

    let is_azure_upstream = upstream_cfg.provider == UpstreamProvider::AzureOpenAi;
    // If client called Azure deployment route without `model` in JSON, inject it when forwarding to OpenAI-compat local upstream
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
                    format!("failed to serialize request payload: {err}"),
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
            "{}/openai/deployments/{deployment}/chat/completions?api-version={ver}",
            upstream_cfg.base_url.trim_end_matches('/')
        )
    } else {
        format!(
            "{}/v1/chat/completions",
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

    if capture_trace {
        state.telemetry.record_trace_prompt(TraceDiffRecord {
            request_id: req_id,
            mode: effective_mode.clone(),
            session_id: session_id.clone(),
            tier0_us,
            vault_us,
            original_prompt: original_prompt_preview,
            anonymized_prompt: anonymized_prompt_preview,
            raw_llm_output: String::new(),
            rehydrated_output: String::new(),
            redactions: redaction_summaries.clone(),
        });
    }

    // Off-hot-path Linux /proc peer enrichment (runs in parallel with Basalt prefill!)
    if needs_async_peer_lookup {
        let tel = Arc::clone(&state.telemetry);
        let data_local = state.data_local_addr;
        tokio::task::spawn_blocking(move || {
            if let Some(peer) = resolve_local_tcp_peer(peer_addr, data_local) {
                tel.enrich_local_peer(req_id, peer);
            }
        });
    }

    if !redaction_summaries.is_empty() {
        let summary_str: Vec<String> = redaction_summaries
            .iter()
            .take(6)
            .map(|r| format!("{} -> {}", r.kind, r.placeholder))
            .collect();
        state.telemetry.push_event(
            EventLevel::Anon,
            Some(req_id),
            format!(
                "#{req_id} {} entidad(es) anonimizadas (tier0={}μs, vault={}μs): {}",
                redaction_summaries.len(),
                tier0_us,
                vault_us,
                summary_str.join(" | ")
            ),
        );
    }

    state.telemetry.push_event(
        EventLevel::Route,
        Some(req_id),
        format!(
            "#{} {} ({}) -> {}:{} [mode:{:?} prio:{} stream:{}] (ovhd {} μs)",
            req_id,
            identity.display_actor(),
            identity.display_address(),
            upstream_name,
            model,
            effective_mode,
            priority.as_str(),
            stream,
            overhead_us
        ),
    );

    // Acquire concurrency slot from upstream priority scheduler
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
            state.telemetry.push_event(
                EventLevel::Queue,
                Some(req_id),
                format!("#{req_id} rejected by scheduler: {err}"),
            );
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

    if queue_wait_ms > 0 {
        state.telemetry.push_event(
            EventLevel::Queue,
            Some(req_id),
            format!(
                "#{req_id} dequeued after {queue_wait_ms} ms (prio:{})",
                priority.as_str()
            ),
        );
    }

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
            state
                .telemetry
                .push_event(EventLevel::Error, Some(req_id), format!("#{req_id} {msg}"));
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

    let rehydrate_pairs = if matches!(effective_mode, GatewayMode::Anonymize | GatewayMode::Hybrid)
    {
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
        let team_budgets = Arc::clone(&state.team_budgets);
        let team_for_stream = identity.team.clone();
        let telemetry = Arc::clone(&state.telemetry);
        let policy = Arc::clone(&state.policy);
        let session_for_stream = session_id.clone();
        let og_cfg = state.policy.config().output_guard;
        let og_tier0 = state.current_tier0();
        let og_known = session_known_values(&state, &session_id);
        let og_tainted = is_session_tainted(&state, &session_id);

        tokio::spawn(async move {
            let _permit_guard = permit;
            let mut inspector = SseStreamInspector::default();
            let mut rehydrator_pipe =
                SseRehydratorPipe::new(rehydrate_pairs, capture_trace).with_output_guard(
                    SseOutputGuard::new(og_cfg, og_tier0, og_known, og_tainted),
                );
            let mut first_token_at: Option<Instant> = None;
            let mut last_broadcast = Instant::now();
            let mut byte_stream = upstream_resp.bytes_stream();
            let mut stream_err: Option<String> = None;
            let mut stream_blocked: Option<(String, String)> = None;
            let mut sse_tool_buf = String::new();

            while let Some(chunk_res) = byte_stream.next().await {
                match chunk_res {
                    Ok(chunk) => {
                        inspector.feed(&chunk);
                        if inspector.saw_first_token && first_token_at.is_none() {
                            first_token_at = Some(Instant::now());
                        }
                        let out_chunk = if rehydrator_pipe.is_noop() {
                            chunk
                        } else {
                            rehydrator_pipe.process_chunk(&chunk)
                        };

                        // Inspect streamed tool_calls deltas against IFC policy before forwarding
                        if let Some((rule, reason)) = inspect_sse_tool_calls(
                            &policy,
                            &session_for_stream,
                            &out_chunk,
                            &mut sse_tool_buf,
                        ) {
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
                                format!("#{req_id} BLOCKED streamed tool_call [{rule}]: {reason}"),
                            );
                            let err_frame = format!(
                                "data: {}\n\ndata: [DONE]\n\n",
                                json!({
                                    "error": {
                                        "type": "aegis_policy_blocked",
                                        "rule": rule,
                                        "message": reason,
                                        "code": 403
                                    }
                                })
                            );
                            let _ = tx.send(Ok(Bytes::from(err_frame)));
                            stream_blocked = Some((rule, reason));
                            break;
                        }

                        if !out_chunk.is_empty() && tx.send(Ok(out_chunk)).is_err() {
                            break;
                        }
                        if last_broadcast.elapsed() >= Duration::from_millis(120) {
                            last_broadcast = Instant::now();
                            if let Some(ft) = first_token_at {
                                let ttft_ms = ft.duration_since(upstream_start).as_millis() as u64;
                                let (pt, ct, rt, ot) = inspector.effective_counts();
                                let decode_secs = ft.elapsed().as_secs_f64();
                                let tok_s = if decode_secs > 0.01 && ct > 1 {
                                    Some((ct - 1) as f64 / decode_secs)
                                } else {
                                    None
                                };
                                telemetry.update_streaming_progress(
                                    req_id,
                                    ttft_ms,
                                    pt,
                                    ct,
                                    rt,
                                    ot,
                                    tok_s,
                                    ingress_start.elapsed().as_millis() as u64,
                                );
                                telemetry.broadcast_snapshot();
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

            if stream_blocked.is_none() && !rehydrator_pipe.is_noop() {
                let tail = rehydrator_pipe.finish();
                if !tail.is_empty() {
                    let _ = tx.send(Ok(tail));
                }
            }

            if capture_trace {
                telemetry.update_trace_response(
                    req_id,
                    std::mem::take(&mut rehydrator_pipe.raw_output_capture),
                    std::mem::take(&mut rehydrator_pipe.rehydrated_output_capture),
                );
            }

            inspector.finish();
            let (pt, ct, rt, ot) = inspector.effective_counts();
            let ttft_ms =
                first_token_at.map(|ft| ft.duration_since(upstream_start).as_millis() as u64);
            let (decode_tok_s, tpot_ms) = if let Some(ft) = first_token_at {
                let decode_secs = ft.elapsed().as_secs_f64();
                if decode_secs > 0.001 && ct > 1 {
                    let tps = (ct - 1) as f64 / decode_secs;
                    (Some(tps), Some(1000.0 / tps))
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            };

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
            if let Some(ref t) = team_for_stream {
                team_budgets.record_tokens(t, pt.saturating_add(ct));
            }
            telemetry.finish_request(
                req_id,
                final_status,
                phase,
                pt,
                ct,
                rt,
                ot,
                ttft_ms,
                ingress_start.elapsed().as_millis() as u64,
                decode_tok_s,
                tpot_ms,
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

    // Non-streaming path (or error response)
    let raw_resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            drop(permit);
            let msg = format!("failed reading upstream response: {err}");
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

    let (final_resp_bytes, raw_text, rehydrated_text, tool_call_block) = if status.is_success() {
        rehydrate_and_guard_non_stream_json(
            &raw_resp_bytes,
            &state,
            &session_id,
            !rehydrate_pairs.is_empty(),
            team_policy.as_ref(),
        )
    } else {
        (raw_resp_bytes, String::new(), String::new(), None)
    };

    if let Some((decision_label, rule, reason)) = tool_call_block {
        let is_trifecta = rule == "ifc:lethal_trifecta";
        state.telemetry.record_policy_block(is_trifecta);
        state
            .telemetry
            .set_request_policy(req_id, decision_label.clone(), Some(rule.clone()));
        state.telemetry.push_event(
            EventLevel::Policy,
            Some(req_id),
            format!("#{req_id} BLOCKED tool_call [{rule}]: {reason}"),
        );
        let (pt, ct, rt, ot) = extract_non_stream_usage(&final_resp_bytes);
        state.telemetry.finish_request(
            req_id,
            StatusCode::FORBIDDEN.as_u16(),
            RequestPhase::Rejected,
            pt,
            ct,
            rt,
            ot,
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

    let total_ms = ingress_start.elapsed().as_millis() as u64;
    let upstream_secs = upstream_start.elapsed().as_secs_f64();
    let (pt, ct, rt, ot) = extract_non_stream_usage(&final_resp_bytes);
    let decode_tok_s = if status.is_success() && upstream_secs > 0.001 && ct > 0 {
        Some(ct as f64 / upstream_secs)
    } else {
        None
    };
    let tpot_ms = decode_tok_s.map(|tps| 1000.0 / tps);

    let phase = if status.is_success() {
        RequestPhase::Completed
    } else {
        RequestPhase::Error
    };
    let err_msg = if status.is_success() {
        None
    } else {
        Some(format!("upstream returned HTTP {}", status.as_u16()))
    };

    if let Some(ref team) = identity.team {
        state
            .team_budgets
            .record_tokens(team, pt.saturating_add(ct));
    }

    state.telemetry.finish_request(
        req_id,
        status.as_u16(),
        phase,
        pt,
        ct,
        rt,
        ot,
        Some(upstream_start.elapsed().as_millis() as u64),
        total_ms,
        decode_tok_s,
        tpot_ms,
        err_msg,
    );

    let mut resp = Response::new(Body::from(final_resp_bytes));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, resp_content_type);
    attach_aegis_headers(resp.headers_mut(), req_id, &session_id, redacted_count);
    resp
}

struct AnonymizeOutcome {
    tier0_us: u64,
    vault_us: u64,
    redactions: Vec<RedactionSummary>,
    detected_kinds: Vec<EntityKind>,
    original_preview: String,
    anonymized_preview: String,
    policy_block: Option<(String, String, String)>,
}

async fn anonymize_messages_payload(
    state: &GatewayState,
    session_id: &str,
    payload: &mut Value,
    capture_preview: bool,
    team_policy: Option<&TeamPolicyConfig>,
) -> anyhow::Result<AnonymizeOutcome> {
    let mut tier0_us: u64 = 0;
    let mut vault_us: u64 = 0;
    let mut redactions = Vec::new();
    let mut detected_kinds = Vec::new();
    let mut orig_parts = Vec::new();
    let mut anon_parts = Vec::new();
    let mut policy_block: Option<(String, String, String)> = None;
    let fail_closed = state.config.semantic.fail_closed_on_error;
    let mut last_user_goal: Option<String> = None;

    if let Some(messages) = payload.get_mut("messages").and_then(Value::as_array_mut) {
        for msg in messages.iter_mut() {
            let role = msg
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("user")
                .to_string();
            let tool_name = msg
                .get("name")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let is_tool_role =
                role.eq_ignore_ascii_case("tool") || role.eq_ignore_ascii_case("tool_result");

            if let Some(content_val) = msg.get_mut("content") {
                match content_val {
                    Value::String(s) => {
                        if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                            last_user_goal = Some(s.clone());
                        }
                        if capture_preview {
                            orig_parts.push(format!("[{role}] {s}"));
                        }
                        let (analysis, cache_hit, t0_u, t1_u) = if is_tool_role {
                            state
                                .span_cache
                                .analyze_pairwise_cached(
                                    &state.current_tier0(),
                                    state.semantic.as_ref(),
                                    last_user_goal.as_deref(),
                                    s,
                                    fail_closed,
                                )
                                .await?
                        } else {
                            state
                                .span_cache
                                .analyze_cached(
                                    &state.current_tier0(),
                                    state.semantic.as_ref(),
                                    s,
                                    fail_closed,
                                )
                                .await?
                        };
                        tier0_us += t0_u + t1_u;
                        state.telemetry.record_cache_lookup(cache_hit);

                        let msg_kinds: Vec<EntityKind> =
                            analysis.spans.iter().map(|sp| sp.kind).collect();
                        let sem_rep = SemanticReport {
                            spans: Vec::new(),
                            injection_score: analysis.injection_score,
                            tool_poisoning_score: analysis.tool_poisoning_score,
                            inference_us: t1_u,
                        };
                        let verdict = state.policy.evaluate_ingress_with_team(
                            session_id,
                            &role,
                            tool_name.as_deref(),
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
                        if matches!(verdict.decision, PolicyDecision::AuditOnly { .. }) {
                            state.telemetry.push_event(
                                EventLevel::Policy,
                                None,
                                format!(
                                    "AUDIT_ONLY [{}]: {}",
                                    verdict.decision.rule().unwrap_or("audit"),
                                    verdict.decision.reason().unwrap_or("audited")
                                ),
                            );
                        }
                        if verdict.decision.is_blocking() && policy_block.is_none() {
                            policy_block = Some((
                                verdict.decision.label().to_string(),
                                verdict.decision.rule().unwrap_or("policy").to_string(),
                                verdict.decision.reason().unwrap_or("blocked").to_string(),
                            ));
                        } else if policy_block.is_none()
                            && state.semantic.is_active()
                            && state.policy.config().multi_turn.enabled
                            && analysis.injection_score
                                >= state.policy.config().multi_turn.split_payload_tier1_trigger
                            && analysis.injection_score
                                < state.policy.config().injection_block_threshold
                            && let Some(joined_win) =
                                state.policy.multi_turn_joined_window(session_id)
                            && let Ok(win_sem) = state.semantic.analyze(&joined_win, &[]).await
                            && win_sem.injection_score
                                >= state.policy.config().injection_block_threshold
                        {
                            let is_tool = role.eq_ignore_ascii_case("tool")
                                || role.eq_ignore_ascii_case("tool_result");
                            if !is_tool && team_policy.is_some_and(|tp| tp.security_audit_mode) {
                                state.telemetry.push_event(
                                    EventLevel::Policy,
                                    None,
                                    format!(
                                        "AUDIT_ONLY [audit_mode:ifc:split_payload_injection]: joined window score {:.2}",
                                        win_sem.injection_score
                                    ),
                                );
                            } else {
                                policy_block = Some((
                                    "BLOCKED".to_string(),
                                    "ifc:split_payload_injection".to_string(),
                                    format!(
                                        "multi-turn joined window injection score {:.2} >= threshold {:.2}",
                                        win_sem.injection_score,
                                        state.policy.config().injection_block_threshold
                                    ),
                                ));
                            }
                        }

                        if !analysis.spans.is_empty() {
                            let tv = Instant::now();
                            let (anon, recs) =
                                state.vault.anonymize_text(session_id, s, &analysis.spans)?;
                            vault_us += tv.elapsed().as_micros() as u64;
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
                        }
                        if capture_preview {
                            anon_parts.push(format!("[{role}] {s}"));
                        }
                    }
                    Value::Array(parts) => {
                        for part in parts.iter_mut() {
                            if part.get("type").and_then(Value::as_str) == Some("text")
                                && let Some(Value::String(s)) = part.get_mut("text")
                            {
                                if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                                    last_user_goal = Some(s.clone());
                                }
                                if capture_preview {
                                    orig_parts.push(format!("[{role}] {s}"));
                                }
                                let (analysis, cache_hit, t0_u, t1_u) = if is_tool_role {
                                    state
                                        .span_cache
                                        .analyze_pairwise_cached(
                                            &state.current_tier0(),
                                            state.semantic.as_ref(),
                                            last_user_goal.as_deref(),
                                            s,
                                            fail_closed,
                                        )
                                        .await?
                                } else {
                                    state
                                        .span_cache
                                        .analyze_cached(
                                            &state.current_tier0(),
                                            state.semantic.as_ref(),
                                            s,
                                            fail_closed,
                                        )
                                        .await?
                                };
                                tier0_us += t0_u + t1_u;
                                state.telemetry.record_cache_lookup(cache_hit);

                                let msg_kinds: Vec<EntityKind> =
                                    analysis.spans.iter().map(|sp| sp.kind).collect();
                                let sem_rep = SemanticReport {
                                    spans: Vec::new(),
                                    injection_score: analysis.injection_score,
                                    tool_poisoning_score: analysis.tool_poisoning_score,
                                    inference_us: t1_u,
                                };
                                let verdict = state.policy.evaluate_ingress_with_team(
                                    session_id,
                                    &role,
                                    tool_name.as_deref(),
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
                                if matches!(verdict.decision, PolicyDecision::AuditOnly { .. }) {
                                    state.telemetry.push_event(
                                        EventLevel::Policy,
                                        None,
                                        format!(
                                            "AUDIT_ONLY [{}]: {}",
                                            verdict.decision.rule().unwrap_or("audit"),
                                            verdict.decision.reason().unwrap_or("audited")
                                        ),
                                    );
                                }
                                if verdict.decision.is_blocking() && policy_block.is_none() {
                                    policy_block = Some((
                                        verdict.decision.label().to_string(),
                                        verdict.decision.rule().unwrap_or("policy").to_string(),
                                        verdict.decision.reason().unwrap_or("blocked").to_string(),
                                    ));
                                }

                                if !analysis.spans.is_empty() {
                                    let tv = Instant::now();
                                    let (anon, recs) = state.vault.anonymize_text(
                                        session_id,
                                        s,
                                        &analysis.spans,
                                    )?;
                                    vault_us += tv.elapsed().as_micros() as u64;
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
                                }
                                if capture_preview {
                                    anon_parts.push(format!("[{role}] {s}"));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Also anonymize assistant history tool_calls arguments so secrets in prior tool calls never leak
            if let Some(tcs) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
                for tc in tcs {
                    if let Some(func) = tc.get_mut("function").and_then(Value::as_object_mut)
                        && let Some(Value::String(args)) = func.get_mut("arguments")
                    {
                        let t0 = Instant::now();
                        let tier0 = state.current_tier0();
                        let (spans, cache_hit) = state.span_cache.scan_cached(&tier0, args);
                        tier0_us += t0.elapsed().as_micros() as u64;
                        state.telemetry.record_cache_lookup(cache_hit);
                        let msg_kinds: Vec<EntityKind> = spans.iter().map(|sp| sp.kind).collect();
                        let _ = state.policy.evaluate_ingress(
                            session_id,
                            &role,
                            tool_name.as_deref(),
                            args,
                            &msg_kinds,
                            None,
                        );
                        if !spans.is_empty() {
                            let tv = Instant::now();
                            let (anon, recs) =
                                state.vault.anonymize_text(session_id, args, &spans)?;
                            vault_us += tv.elapsed().as_micros() as u64;
                            for r in recs {
                                detected_kinds.push(r.kind);
                                redactions.push(RedactionSummary {
                                    kind: format!("{:?}", r.kind),
                                    placeholder: r.placeholder,
                                    source: r.source,
                                    original_len: r.original_len,
                                });
                            }
                            *args = anon;
                        }
                    }
                }
            }
        }
    }

    Ok(AnonymizeOutcome {
        tier0_us,
        vault_us,
        redactions,
        detected_kinds,
        original_preview: truncate_preview(orig_parts.join("\n"), 16 * 1024),
        anonymized_preview: truncate_preview(anon_parts.join("\n"), 16 * 1024),
        policy_block,
    })
}

async fn evaluate_passthrough_ingress(
    state: &GatewayState,
    session_id: &str,
    payload: &Value,
    team_policy: Option<&TeamPolicyConfig>,
) -> anyhow::Result<Option<(String, String, String)>> {
    let Some(messages) = payload.get("messages").and_then(Value::as_array) else {
        return Ok(None);
    };
    let fail_closed = state.config.semantic.fail_closed_on_error;
    let mut last_user_goal: Option<&str> = None;
    for msg in messages {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
        let tool_name = msg.get("name").and_then(Value::as_str);
        let is_tool_role =
            role.eq_ignore_ascii_case("tool") || role.eq_ignore_ascii_case("tool_result");
        if let Some(s) = msg.get("content").and_then(Value::as_str) {
            if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                last_user_goal = Some(s);
            }
            let (analysis, cache_hit, _, t1_u) = if is_tool_role {
                state
                    .span_cache
                    .analyze_pairwise_cached(
                        &state.current_tier0(),
                        state.semantic.as_ref(),
                        last_user_goal,
                        s,
                        fail_closed,
                    )
                    .await?
            } else {
                state
                    .span_cache
                    .analyze_cached(&state.current_tier0(), state.semantic.as_ref(), s, fail_closed)
                    .await?
            };
            state.telemetry.record_cache_lookup(cache_hit);
            let kinds: Vec<EntityKind> = analysis.spans.iter().map(|sp| sp.kind).collect();
            let sem_rep = SemanticReport {
                spans: Vec::new(),
                injection_score: analysis.injection_score,
                tool_poisoning_score: analysis.tool_poisoning_score,
                inference_us: t1_u,
            };
            let v = state.policy.evaluate_ingress_with_team(
                session_id,
                role,
                tool_name,
                s,
                &kinds,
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
            if v.decision.is_blocking() {
                return Ok(Some((
                    v.decision.label().to_string(),
                    v.decision.rule().unwrap_or("policy").to_string(),
                    v.decision.reason().unwrap_or("blocked").to_string(),
                )));
            }
        } else if let Some(parts) = msg.get("content").and_then(Value::as_array) {
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("text")
                    && let Some(s) = part.get("text").and_then(Value::as_str)
                {
                    if role.eq_ignore_ascii_case("user") && !s.trim().is_empty() {
                        last_user_goal = Some(s);
                    }
                    let (analysis, cache_hit, _, t1_u) = if is_tool_role {
                        state
                            .span_cache
                            .analyze_pairwise_cached(
                                &state.current_tier0(),
                                state.semantic.as_ref(),
                                last_user_goal,
                                s,
                                fail_closed,
                            )
                            .await?
                    } else {
                        state
                            .span_cache
                            .analyze_cached(
                                &state.current_tier0(),
                                state.semantic.as_ref(),
                                s,
                                fail_closed,
                            )
                            .await?
                    };
                    state.telemetry.record_cache_lookup(cache_hit);
                    let kinds: Vec<EntityKind> = analysis.spans.iter().map(|sp| sp.kind).collect();
                    let sem_rep = SemanticReport {
                        spans: Vec::new(),
                        injection_score: analysis.injection_score,
                        tool_poisoning_score: analysis.tool_poisoning_score,
                        inference_us: t1_u,
                    };
                    let v = state.policy.evaluate_ingress_with_team(
                        session_id,
                        role,
                        tool_name,
                        s,
                        &kinds,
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
                    if v.decision.is_blocking() {
                        return Ok(Some((
                            v.decision.label().to_string(),
                            v.decision.rule().unwrap_or("policy").to_string(),
                            v.decision.reason().unwrap_or("blocked").to_string(),
                        )));
                    }
                }
            }
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reject_ingress_policy(
    state: &GatewayState,
    identity: &ClientIdentity,
    model: &str,
    effective_mode: GatewayMode,
    priority: Priority,
    stream: bool,
    ingress_start: Instant,
    tier0_us: u64,
    vault_us: u64,
    redacted_count: u32,
    engagement_id: Option<String>,
    (decision_label, rule, reason): (String, String, String),
    trace: Option<TraceDiffRecord>,
) -> Response {
    let req_id = state.telemetry.next_request_id();
    let overhead_us = ingress_start.elapsed().as_micros() as u64;
    let is_trifecta = rule == "ifc:lethal_trifecta";
    state.telemetry.record_policy_block(is_trifecta);
    state.telemetry.start_request(
        req_id,
        identity,
        model.to_string(),
        "policy-guard".to_string(),
        effective_mode,
        priority,
        stream,
        overhead_us,
        tier0_us,
        vault_us,
        redacted_count,
    );
    state.telemetry.set_request_engagement(req_id, engagement_id);
    if let Some(mut rec) = trace {
        rec.request_id = req_id;
        state.telemetry.record_trace_prompt(rec);
    }
    state
        .telemetry
        .set_request_policy(req_id, decision_label.clone(), Some(rule.clone()));
    state.telemetry.push_event(
        EventLevel::Policy,
        Some(req_id),
        format!("#{req_id} BLOCKED ingress [{rule}]: {reason}"),
    );
    state.telemetry.emit_alert(AlertEvent {
        event_kind: if is_trifecta {
            "lethal_trifecta".to_string()
        } else {
            "tier1_attack_blocked".to_string()
        },
        severity: "high".to_string(),
        title: format!("Ingress blocked by {rule}"),
        summary: format!("Blocked request #{req_id} on model '{model}': {reason}"),
        session_id: None,
        actor: Some(identity.display_actor()),
        rule: Some(rule.clone()),
        target: Some(model.to_string()),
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
    policy_blocked_error(&rule, &reason, &decision_label)
}

fn inspect_sse_tool_calls(
    policy: &aegis_policy::PolicyEngine,
    session_id: &str,
    chunk: &[u8],
    line_buf: &mut String,
) -> Option<(String, String)> {
    let text = std::str::from_utf8(chunk).ok()?;
    if !text.contains("tool_calls") && line_buf.is_empty() {
        return None;
    }
    line_buf.push_str(text);
    if line_buf.len() > 1024 * 1024 && !line_buf.contains('\n') {
        line_buf.clear();
        return None;
    }
    while let Some(nl) = line_buf.find('\n') {
        let line = line_buf[..nl].trim().to_string();
        line_buf.drain(..=nl);
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            continue;
        };
        let Some(choices) = val.get("choices").and_then(Value::as_array) else {
            continue;
        };
        for ch in choices {
            let Some(tcs) = ch
                .get("delta")
                .and_then(|d| d.get("tool_calls"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            for tc in tcs {
                if let Some(func) = tc.get("function") {
                    let name = func.get("name").and_then(Value::as_str).unwrap_or("");
                    let args = func.get("arguments").and_then(Value::as_str).unwrap_or("");
                    if !name.is_empty() {
                        let v = policy.evaluate_tool_call(session_id, name, args);
                        if v.decision.is_blocking() {
                            return Some((
                                v.decision.rule().unwrap_or("policy").to_string(),
                                v.decision.reason().unwrap_or("blocked").to_string(),
                            ));
                        }
                    } else if !args.is_empty() {
                        // Also check invisible unicode smuggling in continuation argument chunks
                        let v = policy.evaluate_tool_call(session_id, "stream_continuation", args);
                        if matches!(
                            v.decision,
                            PolicyDecision::Deny { ref rule, .. } if rule == "ifc:tool_arg_unicode_smuggling"
                        ) {
                            return Some((
                                v.decision.rule().unwrap_or("policy").to_string(),
                                v.decision.reason().unwrap_or("blocked").to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    None
}

fn extract_messages_preview(payload: &Value) -> String {
    let mut parts = Vec::new();
    if let Some(messages) = payload.get("messages").and_then(Value::as_array) {
        for msg in messages {
            let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
            if let Some(s) = msg.get("content").and_then(Value::as_str) {
                parts.push(format!("[{role}] {s}"));
            }
        }
    }
    truncate_preview(parts.join("\n"), 16 * 1024)
}

pub(crate) fn truncate_preview(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s.push_str("…");
    s
}

fn rehydrate_and_guard_non_stream_json(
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

    let mut raw_capture = String::new();
    let mut reh_capture = String::new();
    let mut modified = false;
    let mut policy_block: Option<(String, String, String)> = None;

    let og_cfg = state.policy.config().output_guard;
    let og_tier0 = state.current_tier0();
    let og_known = session_known_values(state, session_id);
    let og_tainted = is_session_tainted(state, session_id);

    if let Some(choices) = val.get_mut("choices").and_then(Value::as_array_mut) {
        for choice in choices {
            if let Some(msg) = choice.get_mut("message").and_then(Value::as_object_mut) {
                if let Some(Value::String(content)) = msg.get_mut("content") {
                    raw_capture.push_str(content);
                    if do_rehydrate
                        && let Ok(restored) = state.vault.rehydrate_text(session_id, content)
                    {
                        if restored != *content {
                            *content = restored;
                            modified = true;
                        }
                    }
                    let og = apply_output_guard(content, &og_cfg, &og_tier0, &og_known, og_tainted);
                    if let Some((rule, reason)) = og.blocked {
                        policy_block = Some(("deny".to_string(), rule.to_string(), reason));
                        break;
                    }
                    if og.modified {
                        *content = og.text;
                        modified = true;
                    }
                    for f in og.findings {
                        state.telemetry.push_event(
                            EventLevel::Policy,
                            None,
                            format!("OutputGuard [{}]: {}", f.rule, f.detail),
                        );
                    }
                    reh_capture.push_str(content);
                }
                for key in ["reasoning_content", "reasoning"] {
                    if do_rehydrate
                        && let Some(Value::String(rc)) = msg.get_mut(key)
                        && let Ok(restored) = state.vault.rehydrate_text(session_id, rc)
                        && restored != *rc
                    {
                        *rc = restored;
                        modified = true;
                    }
                }
                if let Some(tcs) = msg.get_mut("tool_calls").and_then(Value::as_array_mut) {
                    for tc in tcs {
                        if let Some(func) = tc.get_mut("function").and_then(Value::as_object_mut) {
                            let name = func
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            if do_rehydrate
                                && let Some(Value::String(args)) = func.get_mut("arguments")
                                && let Ok(restored) = state.vault.rehydrate_text(session_id, args)
                                && restored != *args
                            {
                                *args = restored;
                                modified = true;
                            }
                            let args_str = func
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
                                let verdict = state.policy.evaluate_tool_call_with_team(
                                    session_id,
                                    &name,
                                    args_str,
                                    team_policy,
                                );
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

    let bytes = if modified {
        serde_json::to_vec(&val)
            .map(Bytes::from)
            .unwrap_or_else(|_| Bytes::copy_from_slice(raw_bytes))
    } else {
        Bytes::copy_from_slice(raw_bytes)
    };
    (bytes, raw_capture, reh_capture, policy_block)
}

pub(crate) fn attach_aegis_headers(
    headers: &mut HeaderMap,
    req_id: u64,
    session_id: &str,
    redacted_count: u32,
) {
    if let Ok(v) = HeaderValue::from_str(&req_id.to_string()) {
        headers.insert("x-aegis-request-id", v);
    }
    if let Ok(v) = HeaderValue::from_str(session_id) {
        headers.insert("x-aegis-session", v);
    }
    if let Ok(v) = HeaderValue::from_str(&redacted_count.to_string()) {
        headers.insert("x-aegis-redacted", v);
    }
}

pub(crate) fn parse_mode_header(value: &str) -> Option<GatewayMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "passthrough" | "pass" | "off" => Some(GatewayMode::Passthrough),
        "anonymize" | "anon" | "on" => Some(GatewayMode::Anonymize),
        "hybrid" => Some(GatewayMode::Hybrid),
        _ => None,
    }
}

/// Validates and extracts optional `X-Engagement-Id` header for cryptographic Vault/audit isolation
/// between audited clients (must be 1..=64 ASCII `[A-Za-z0-9._-]`, fail-closed 400 on invalid chars).
pub(crate) fn extract_engagement_id(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(raw) = headers.get("x-engagement-id") else {
        return Ok(None);
    };
    let s = raw
        .to_str()
        .map(str::trim)
        .map_err(|_| json_error(StatusCode::BAD_REQUEST, "invalid X-Engagement-Id header encoding".to_string()))?;
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() > 64
        || s == "."
        || s == ".."
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(json_error(
            StatusCode::BAD_REQUEST,
            format!(
                "invalid X-Engagement-Id '{s}': allowed 1..=64 ASCII chars [A-Za-z0-9._-]"
            ),
        ));
    }
    Ok(Some(s.to_string()))
}

/// Scopes a session key by engagement (`eng:{engagement}::{session}`) so Vault XChaCha20-Poly1305 keys,
/// HA Redis namespaces, and IFC taint lattices are cryptographically isolated per audited client.
pub(crate) fn scope_session_with_engagement(
    session_id: String,
    engagement_id: Option<&str>,
) -> String {
    match engagement_id {
        Some(eng) => format!("eng:{eng}::{session_id}"),
        None => session_id,
    }
}

pub(crate) fn resolve_session_id(headers: &HeaderMap, identity: &ClientIdentity, payload: &Value) -> String {
    if let Some(hdr) = headers
        .get("x-gw-session")
        .or_else(|| headers.get("x-aegis-session"))
        .or_else(|| headers.get("x-session-id"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return hdr.to_string();
    }

    // Stable per-conversation fallback derived from client IP + first message content hash
    let mut hasher = blake3::Hasher::new();
    hasher.update(identity.source_ip.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(identity.user.as_bytes());
    if let Some(first_msg) = payload
        .get("messages")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        if let Some(s) = first_msg.get("content").and_then(Value::as_str) {
            let end = s.len().min(128);
            hasher.update(&s.as_bytes()[..end]);
        }
    }
    let hex = hasher.finalize().to_hex();
    format!("auto-{}", &hex[..16])
}

fn extract_non_stream_usage(bytes: &[u8]) -> (u64, u64, u64, u64) {
    let Ok(val) = serde_json::from_slice::<Value>(bytes) else {
        return (0, 0, 0, 0);
    };
    let Some(usage) = val.get("usage").and_then(Value::as_object) else {
        return (0, 0, 0, 0);
    };
    let pt = usage.get("prompt_tokens").and_then(Value::as_u64).unwrap_or(0);
    let ct = usage
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let rt = usage
        .get("completion_tokens_details")
        .and_then(|d| d.get("reasoning_tokens"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let ot = ct.saturating_sub(rt);
    (pt, ct, rt, ot)
}

/// Enforces per-department daily token budget (unlimited when `None`/`0`),
/// model allowlist, and forced gateway mode.
pub(crate) fn enforce_team_ingress_policy(
    state: &GatewayState,
    identity: &ClientIdentity,
    model: &str,
    requested_mode: GatewayMode,
) -> Result<(GatewayMode, Option<TeamPolicyConfig>), Response> {
    let Some(ref team) = identity.team else {
        return Ok((requested_mode, None));
    };
    let pol = state.policy.config();
    let Some(tp) = pol.teams.get(team).cloned() else {
        return Ok((requested_mode, None));
    };

    if let Err((used, limit)) = state.team_budgets.check_budget(team, tp.finite_budget()) {
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!("Team '{team}' exceeded daily token budget ({used}/{limit})"),
        );
        state.telemetry.record_admin_audit(
            &identity.display_actor(),
            identity.auth_source.as_str(),
            "team_policy:daily_budget_exceeded",
            team,
            "rate_limited",
            429,
            Some(format!("used={used} limit={limit}")),
        );
        return Err(json_error(
            StatusCode::TOO_MANY_REQUESTS,
            format!("team '{team}' exceeded daily token budget ({used}/{limit} tokens)"),
        ));
    }

    if !tp.is_model_allowed(model) {
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!("Team '{team}' denied model '{model}' (not in allowed_models)"),
        );
        state.telemetry.record_admin_audit(
            &identity.display_actor(),
            identity.auth_source.as_str(),
            "team_policy:model_denied",
            model,
            "deny",
            403,
            Some(format!("team={team}")),
        );
        return Err(policy_blocked_error(
            "team_policy:model_denied",
            &format!("team '{team}' is not authorized to invoke model '{model}'"),
            "deny",
        ));
    }

    let effective_mode = tp.force_mode.clone().unwrap_or(requested_mode);
    Ok((effective_mode, Some(tp)))
}

/// Zero-blocking identity resolution on the critical hot path (< 10 μs for API keys/mTLS/loopback;
/// cached JWKS verification when optional OIDC JWT is enabled).
pub(crate) async fn resolve_identity_fast(
    state: &GatewayState,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    mtls: Option<MtlsPeerIdentity>,
) -> Result<(ClientIdentity, bool, Priority, Option<u32>, Option<u32>), Response> {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let is_trusted_proxy = state
        .config
        .server
        .trusted_proxies
        .contains(&peer_addr.ip());

    let forwarded_ip = if is_trusted_proxy {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .and_then(|ip| ip.trim().parse::<IpAddr>().ok())
    } else {
        None
    };

    let mut needs_async_lookup = false;
    let local_peer = if state.config.server.resolve_local_peer && peer_addr.ip().is_loopback() {
        let cached = lookup_cached_local_peer(peer_addr, state.data_local_addr);
        if cached.is_none() {
            needs_async_lookup = true;
        }
        cached
    } else {
        None
    };

    let live_auth = state.current_auth();

    // 1. Check API Key or optional OIDC JWT via:
    //    - `Authorization: Bearer <token>` (OpenAI / OIDC / standard)
    //    - `api-key: <token>` (native Microsoft Azure OpenAI SDKs)
    //    - `x-goog-api-key: <token>` (native Google Gemini GenAI SDKs)
    let bearer_token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
        .map(str::trim);

    let provider_api_key = bearer_token
        .or_else(|| {
            headers
                .get("api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            headers
                .get("x-goog-api-key")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    if let Some(token) = provider_api_key {
        if let Some(key_cfg) = live_auth.find_key(token) {
            return Ok((
                ClientIdentity {
                    source_ip: peer_addr.ip(),
                    source_port: peer_addr.port(),
                    forwarded_ip,
                    user: key_cfg.user.clone(),
                    team: key_cfg.team.clone(),
                    role: key_cfg.role.clone(),
                    auth_source: AuthSource::ApiKey,
                    local_peer,
                    user_agent,
                },
                needs_async_lookup,
                key_cfg.default_priority,
                key_cfg.max_tokens_cap,
                key_cfg.rpm_limit,
            ));
        }

        if state.oidc.is_enabled() && OidcVerifier::looks_like_jwt(token) {
            match state.oidc.verify_token(token).await {
                Ok(verified) => {
                    let role = verified
                        .admin_role
                        .map(|r| r.as_str().to_string())
                        .or_else(|| verified.roles.first().cloned())
                        .unwrap_or_else(|| "oidc_user".to_string());
                    return Ok((
                        ClientIdentity {
                            source_ip: peer_addr.ip(),
                            source_port: peer_addr.port(),
                            forwarded_ip,
                            user: verified.user,
                            team: verified.team,
                            role,
                            auth_source: AuthSource::OidcJwt,
                            local_peer,
                            user_agent,
                        },
                        false,
                        Priority::Normal,
                        None,
                        None,
                    ));
                }
                Err(err) => {
                    return Err(json_error(
                        StatusCode::UNAUTHORIZED,
                        format!("invalid OIDC JWT: {err}"),
                    ));
                }
            }
        }
    }

    // 1b. Verified mutual TLS (mTLS) X.509 client certificate identity
    if let Some(cert_peer) = mtls {
        return Ok((
            ClientIdentity {
                source_ip: peer_addr.ip(),
                source_port: peer_addr.port(),
                forwarded_ip,
                user: cert_peer.subject_cn,
                team: None,
                role: "mtls".to_string(),
                auth_source: AuthSource::MtlsCert,
                local_peer,
                user_agent,
            },
            false,
            Priority::Normal,
            None,
            None,
        ));
    }

    if live_auth.require_auth {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "missing or invalid API key".to_string(),
        ));
    }

    // 2. Trusted SSO proxy header
    if is_trusted_proxy
        && let Some(hdr_user) = headers
            .get("x-forwarded-user")
            .or_else(|| headers.get("x-gw-user"))
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.trim().is_empty())
    {
        return Ok((
            ClientIdentity {
                source_ip: peer_addr.ip(),
                source_port: peer_addr.port(),
                forwarded_ip,
                user: hdr_user.trim().to_string(),
                team: None,
                role: "sso".to_string(),
                auth_source: AuthSource::TrustedHeader,
                local_peer,
                user_agent,
            },
            needs_async_lookup,
            Priority::Normal,
            None,
            None,
        ));
    }

    // 3. Cached Linux local peer attribution
    if let Some(ref peer) = local_peer {
        let user = peer
            .username
            .clone()
            .unwrap_or_else(|| format!("uid:{}", peer.uid));
        return Ok((
            ClientIdentity {
                source_ip: peer_addr.ip(),
                source_port: peer_addr.port(),
                forwarded_ip,
                user,
                team: None,
                role: "local".to_string(),
                auth_source: AuthSource::LocalProcUid,
                local_peer,
                user_agent,
            },
            false,
            Priority::Normal,
            None,
            None,
        ));
    }

    // 4. Fallback (will be patched asynchronously to local_proc_uid if loopback)
    Ok((
        ClientIdentity {
            source_ip: peer_addr.ip(),
            source_port: peer_addr.port(),
            forwarded_ip,
            user: format!("local@{}", forwarded_ip.unwrap_or(peer_addr.ip())),
            team: None,
            role: "local".to_string(),
            auth_source: AuthSource::Anonymous,
            local_peer: None,
            user_agent,
        },
        needs_async_lookup,
        Priority::Normal,
        None,
        None,
    ))
}

pub(crate) fn json_error(status: StatusCode, message: String) -> Response {
    let body = json!({
        "error": {
            "message": message,
            "type": "aegis_gateway_error",
            "code": status.as_u16()
        }
    });
    (status, axum::Json(body)).into_response()
}

pub(crate) fn policy_blocked_error(rule: &str, reason: &str, decision: &str) -> Response {
    let body = json!({
        "error": {
            "message": reason,
            "type": "aegis_policy_blocked",
            "rule": rule,
            "decision": decision,
            "code": 403
        }
    });
    let mut resp = (StatusCode::FORBIDDEN, axum::Json(body)).into_response();
    if let Ok(v) = HeaderValue::from_str(rule) {
        resp.headers_mut().insert("x-aegis-policy-rule", v);
    }
    resp
}
