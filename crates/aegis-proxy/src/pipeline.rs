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

/// Authenticated Data Plane caller context after API key / OIDC / mTLS / loopback resolution
/// and per-key RPM rate-limit enforcement.
pub(crate) struct AuthContext {
    pub identity: ClientIdentity,
    pub needs_async_peer_lookup: bool,
    pub key_priority: Priority,
    pub key_max_tokens_cap: Option<u32>,
}

/// Route-specific overrides for [`prepare_llm_ingress`].
pub(crate) struct LlmIngressOptions<'a> {
    pub model_override: Option<String>,
    pub default_model: &'a str,
    pub stream_override: Option<bool>,
    pub route_label: Option<&'a str>,
}

/// Normalized ingress context shared by all JSON LLM proxy routes (OpenAI Chat,
/// OpenAI Responses, Azure OpenAI, Google Gemini/Vertex AI, and Anthropic Messages).
pub(crate) struct LlmIngressCtx {
    pub ingress_start: Instant,
    pub identity: ClientIdentity,
    pub needs_async_peer_lookup: bool,
    pub key_max_tokens_cap: Option<u32>,
    pub payload: Value,
    pub model: String,
    pub stream: bool,
    pub priority: Priority,
    pub effective_mode: GatewayMode,
    pub team_policy: Option<TeamPolicyConfig>,
    pub engagement_id: Option<String>,
    pub session_id: String,
}

/// Borrowed request metadata passed to blocked-ingress telemetry and audit helpers.
pub(crate) struct IngressSummary<'a> {
    pub identity: &'a ClientIdentity,
    pub model: &'a str,
    pub mode: GatewayMode,
    pub priority: Priority,
    pub stream: bool,
    pub ingress_start: Instant,
    pub engagement_id: Option<&'a str>,
}

/// Accumulates Tier-0/Tier-1 timing, detected entity kinds, and Vault redactions across
/// all text fields of an LLM request.
#[derive(Default)]
pub(crate) struct ScanAccum {
    pub redactions: Vec<RedactionSummary>,
    pub detected_kinds: Vec<EntityKind>,
    pub tier0_us: u64,
    pub vault_us: u64,
}

/// Request-level scanning scope shared across every text field in a single request.
#[derive(Clone, Copy)]
pub(crate) struct TextScanScope<'a> {
    pub session_id: &'a str,
    pub team_policy: Option<&'a TeamPolicyConfig>,
    pub do_anonymize: bool,
}

/// Per-field attribution for IFC/Pairwise Task-Drift scanning.
#[derive(Clone, Copy)]
pub(crate) struct TextFieldMeta<'a> {
    pub role: &'a str,
    pub source_name: Option<&'a str>,
    pub user_goal: Option<&'a str>,
}

/// Structured failure returned by [`scan_and_optionally_anonymize`].
pub(crate) enum ScanError {
    PolicyBlocked {
        rule: String,
        reason: String,
        decision: String,
    },
    FailClosed(String),
}

impl ScanError {
    /// Flattens either policy block or fail-closed error into `(rule, reason, decision)` for
    /// handlers that map both to HTTP 403 policy-blocked responses.
    pub(crate) fn into_policy_tuple(self) -> (String, String, String) {
        match self {
            Self::PolicyBlocked {
                rule,
                reason,
                decision,
            } => (rule, reason, decision),
            Self::FailClosed(reason) => (
                "tier1:fail_closed_error".to_string(),
                reason,
                "deny".to_string(),
            ),
        }
    }
}

/// Authenticates a Data Plane request and enforces per-key RPM rate limits (returning HTTP 429
/// with `Retry-After` and a telemetry event on limit breach).
pub(crate) async fn authenticate_and_rate_limit(
    state: &GatewayState,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
    mtls: Option<MtlsPeerIdentity>,
    route_label: Option<&str>,
) -> Result<AuthContext, Response> {
    let (identity, needs_async_peer_lookup, key_priority, key_max_tokens_cap, key_rpm_limit) =
        resolve_identity_fast(state, peer_addr, headers, mtls).await?;

    if let Some(rpm) = key_rpm_limit
        && let Err(retry_after) = state.rpm_limiter.check_and_record(&identity.user, rpm)
    {
        let suffix = route_label
            .map(|r| format!(" on {r}"))
            .unwrap_or_default();
        state.telemetry.push_event(
            EventLevel::Policy,
            None,
            format!(
                "RPM limit ({rpm}/min) exceeded for user '{}'{suffix} — retry after {retry_after}s",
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
        return Err(resp);
    }

    Ok(AuthContext {
        identity,
        needs_async_peer_lookup,
        key_priority,
        key_max_tokens_cap,
    })
}

/// Unified ingress prelude for all JSON LLM endpoints: authenticates, enforces RPM limits,
/// parses JSON payload, resolves model/stream/priority/mode, enforces team budget & allowlists,
/// scopes session with `X-Engagement-Id`, and pulls HA Vault state if configured.
pub(crate) async fn prepare_llm_ingress(
    state: &GatewayState,
    peer_addr: SocketAddr,
    mtls: Option<MtlsPeerIdentity>,
    headers: &HeaderMap,
    body_bytes: &[u8],
    opts: LlmIngressOptions<'_>,
) -> Result<LlmIngressCtx, Response> {
    let ingress_start = Instant::now();
    let auth =
        authenticate_and_rate_limit(state, peer_addr, headers, mtls, opts.route_label).await?;

    let payload: Value = serde_json::from_slice(body_bytes).map_err(|err| {
        json_error(
            StatusCode::BAD_REQUEST,
            format!("invalid JSON body: {err}"),
        )
    })?;

    let model = opts.model_override.unwrap_or_else(|| {
        payload
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(opts.default_model)
            .to_string()
    });
    let stream = opts.stream_override.unwrap_or_else(|| {
        payload
            .get("stream")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    });

    let priority = headers
        .get("x-gw-priority")
        .and_then(|v| v.to_str().ok())
        .and_then(Priority::from_header_str)
        .unwrap_or(auth.key_priority);

    let requested_mode = headers
        .get("x-gw-mode")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_mode_header)
        .unwrap_or_else(|| state.config.routing.default_mode.clone());

    let (effective_mode, team_policy) =
        enforce_team_ingress_policy(state, &auth.identity, &model, requested_mode)?;

    let engagement_id = extract_engagement_id(headers)?;
    let session_id = scope_session_with_engagement(
        resolve_session_id(headers, &auth.identity, &payload),
        engagement_id.as_deref(),
    );

    if let Some(ref ha) = state.ha_sync {
        ha.pull_vault_if_missing(&state.vault, &session_id).await;
    }

    Ok(LlmIngressCtx {
        ingress_start,
        identity: auth.identity,
        needs_async_peer_lookup: auth.needs_async_peer_lookup,
        key_max_tokens_cap: auth.key_max_tokens_cap,
        payload,
        model,
        stream,
        priority,
        effective_mode,
        team_policy,
        engagement_id,
        session_id,
    })
}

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
pub(crate) async fn scan_and_optionally_anonymize(
    state: &GatewayState,
    scope: TextScanScope<'_>,
    meta: TextFieldMeta<'_>,
    text: &str,
    accum: &mut ScanAccum,
) -> Result<Option<String>, ScanError> {
    let tier0 = state.current_tier0();
    let fail_closed = state.config.semantic.fail_closed_on_error;
    let is_tool_role =
        meta.role.eq_ignore_ascii_case("tool") || meta.role.eq_ignore_ascii_case("tool_result");
    let (cached, hit, t0_us, t1_us) = if is_tool_role {
        state
            .span_cache
            .analyze_pairwise_cached(
                &tier0,
                state.semantic.as_ref(),
                meta.user_goal,
                text,
                fail_closed,
            )
            .await
    } else {
        state
            .span_cache
            .analyze_cached(&tier0, state.semantic.as_ref(), text, fail_closed)
            .await
    }
    .map_err(|e| {
        ScanError::FailClosed(format!(
            "Tier-1 semantic inference failed (fail-closed): {e}"
        ))
    })?;
    accum.tier0_us += t0_us + t1_us;
    state.telemetry.record_cache_lookup(hit);

    let spans = cached.spans.as_ref();
    let kinds: Vec<EntityKind> = spans.iter().map(|s| s.kind).collect();
    for k in &kinds {
        if !accum.detected_kinds.contains(k) {
            accum.detected_kinds.push(*k);
        }
    }

    let sem_report = SemanticReport {
        spans: Vec::new(),
        injection_score: cached.injection_score,
        tool_poisoning_score: cached.tool_poisoning_score,
        inference_us: t1_us,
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
        scope.session_id,
        meta.role,
        meta.source_name,
        text,
        &kinds,
        sem_ref,
        scope.team_policy,
    );
    if verdict.decision.is_blocking() {
        return Err(ScanError::PolicyBlocked {
            rule: verdict.decision.rule().unwrap_or("policy").to_string(),
            reason: verdict
                .decision
                .reason()
                .unwrap_or("blocked by policy")
                .to_string(),
            decision: verdict.decision.label().to_string(),
        });
    }

    if !scope.do_anonymize || spans.is_empty() {
        return Ok(None);
    }

    let tv = Instant::now();
    let (anon, records) = state
        .vault
        .anonymize_text(scope.session_id, text, spans)
        .map_err(|e| ScanError::FailClosed(format!("vault anonymization failed: {e}")))?;
    accum.vault_us += tv.elapsed().as_micros() as u64;

    for r in records {
        accum.redactions.push(RedactionSummary {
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
pub(crate) fn reject_ingress_policy(
    state: &GatewayState,
    ingress: &IngressSummary<'_>,
    accum: &ScanAccum,
    (decision_label, rule, reason): (String, String, String),
    trace: Option<TraceDiffRecord>,
) -> Response {
    let req_id = state.telemetry.next_request_id();
    let overhead_us = ingress.ingress_start.elapsed().as_micros() as u64;
    let is_trifecta = rule == "ifc:lethal_trifecta";
    state.telemetry.record_policy_block(is_trifecta);
    state.telemetry.start_request(
        req_id,
        ingress.identity,
        ingress.model.to_string(),
        "policy-guard".to_string(),
        ingress.mode.clone(),
        ingress.priority,
        ingress.stream,
        overhead_us,
        accum.tier0_us,
        accum.vault_us,
        accum.redactions.len() as u32,
    );
    state
        .telemetry
        .set_request_engagement(req_id, ingress.engagement_id.map(ToString::to_string));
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
        summary: format!(
            "Blocked request #{req_id} on model '{}': {reason}",
            ingress.model
        ),
        session_id: None,
        actor: Some(ingress.identity.display_actor()),
        rule: Some(rule.clone()),
        target: Some(ingress.model.to_string()),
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
        ingress.ingress_start.elapsed().as_millis() as u64,
        None,
        None,
        Some(format!("[{rule}] {reason}")),
    );
    policy_blocked_error(&rule, &reason, &decision_label)
}

/// Records a pre-assigned blocked ingress request into telemetry & BLAKE3 audit (shared by Responses & Gemini).
pub(crate) fn record_blocked_ingress(
    state: &GatewayState,
    protocol_label: &str,
    req_id: u64,
    ingress: &IngressSummary<'_>,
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
        ingress.identity,
        ingress.model.to_string(),
        "policy-guard".to_string(),
        ingress.mode.clone(),
        ingress.priority,
        ingress.stream,
        ingress.ingress_start.elapsed().as_micros() as u64,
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
        ingress.ingress_start.elapsed().as_millis() as u64,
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
