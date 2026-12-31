//! Shared cross-provider Data Plane pipeline helpers used across OpenAI Chat,
//! OpenAI Responses, Microsoft Azure OpenAI, Google Gemini/Vertex AI, Anthropic Messages,
//! Document/Vision DLP, and Streamable HTTP MCP routes.
//!
//! Centralizing identity resolution, engagement scoping, team ingress policies,
//! cached Tier-0/Tier-1 text scanning & anonymization, blocked-request telemetry,
//! and standardized HTTP headers/error formatting eliminates duplication and guarantees
//! uniform fail-closed enforcement across all supported LLM protocols.

use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use aegis_core::{
    AuthSource, ClientIdentity, EntityKind, GatewayMode, MtlsPeerIdentity, Priority,
    SemanticReport, TeamPolicyConfig,
};
use aegis_telemetry::{
    AlertEvent, EventLevel, RedactionSummary, RequestPhase, TraceDiffRecord,
    lookup_cached_local_peer,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::GatewayState;
use crate::oidc::OidcVerifier;

/// Truncates a UTF-8 preview string cleanly on a character boundary, appending `…` if cut.
pub(crate) fn truncate_preview(mut s: String, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s.push('…');
    s
}

/// Attaches standard Aegis observability response headers.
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
    let s = raw.to_str().map(str::trim).map_err(|_| {
        json_error(
            StatusCode::BAD_REQUEST,
            "invalid X-Engagement-Id header encoding".to_string(),
        )
    })?;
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

pub(crate) fn resolve_session_id(
    headers: &HeaderMap,
    identity: &ClientIdentity,
    payload: &Value,
) -> String {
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
        && let Some(s) = first_msg.get("content").and_then(Value::as_str)
    {
        let end = s.len().min(128);
        hasher.update(&s.as_bytes()[..end]);
    }
    let hex = hasher.finalize().to_hex();
    format!("auto-{}", &hex[..16])
}

/// Enforces per-team FinOps daily token budget, model allowlist, and forced gateway mode.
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

/// Scans a text field with cached Tier-0 + Tier-1 (single-text or Pairwise Task-Drift for tool roles),
/// evaluates IFC/Multi-Turn policy, and optionally anonymizes detected spans into the session Vault.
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

/// Records telemetry, SOC alert, audit entry, and returns a standardized HTTP 403 policy rejection.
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

/// Records a pre-assigned blocked ingress request into telemetry & BLAKE3 audit (shared by Responses & Gemini).
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_blocked_ingress(
    state: &GatewayState,
    protocol_label: &str,
    req_id: u64,
    identity: &ClientIdentity,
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
        format!("#{req_id} BLOCKED {protocol_label} ingress [{rule}]: {reason}"),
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
