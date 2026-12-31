use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_core::{
    ConfidentialityLevel, EntityKind, MtlsPeerIdentity, TeamDlpOverride, TeamPolicyConfig,
    VisionDlpAction,
};
use aegis_dlp::{
    DlpVerdict, VisionDlpVerdict, evaluate_document_dlp, evaluate_image_dlp,
};
use aegis_telemetry::{AlertEvent, EventLevel, RequestPhase};
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use base64::Engine;
use bytes::Bytes;
use serde_json::Value;

use crate::GatewayState;
use crate::completions::{
    json_error, policy_blocked_error, resolve_identity_fast, resolve_session_id,
};

/// Returns the set of original sensitive strings already stored in the session vault
/// (so Output Guardrails distinguish user-owned credentials from novel leaked credentials).
pub(crate) fn session_known_values(state: &GatewayState, session_id: &str) -> HashSet<String> {
    state
        .vault
        .session_rehydration_pairs(session_id)
        .unwrap_or_default()
        .into_iter()
        .map(|(_, orig)| orig.to_string())
        .collect()
}

/// Checks if the session currently has Confidential or Untrusted IFC taint.
pub(crate) fn is_session_tainted(state: &GatewayState, session_id: &str) -> bool {
    let snap = state.policy.session_snapshot(session_id);
    snap.max_confidentiality >= ConfidentialityLevel::Confidential || snap.tainted_by_untrusted
}

/// Inspects any inline Base64 document attachments AND multimodal Vision images inside a JSON request:
/// - Documents: Anthropic `document`, Google Gemini `inlineData` (non-image), OpenAI `input_file`
/// - Vision Images: OpenAI `image_url`/`input_image`, Anthropic `image`, Google Gemini `inlineData` (`image/*`)
pub(crate) async fn inspect_inline_attachments(
    state: &GatewayState,
    session_id: &str,
    payload: &Value,
    team_policy: Option<&TeamPolicyConfig>,
) -> Result<Vec<EntityKind>, (&'static str, String)> {
    if !state.config.dlp.enabled {
        return Ok(Vec::new());
    }

    let mut found_docs: Vec<(Option<String>, Option<String>, String)> = Vec::new();
    let mut found_images: Vec<InlineImagePart> = Vec::new();
    collect_inline_attachments(payload, &mut found_docs, &mut found_images, 0);
    if found_docs.is_empty() && found_images.is_empty() {
        return Ok(Vec::new());
    }

    let tier0 = state.current_tier0();
    let dlp_override: Option<&TeamDlpOverride> = team_policy.and_then(|tp| tp.dlp.as_ref());
    let inj_thresh = state.policy.config().injection_block_threshold;
    let mut all_kinds = Vec::new();

    // 1. Inspect Vision images (Layer A pure-Rust structural/metadata + optional Layer B OCR)
    if state.config.dlp.vision.enabled && !found_images.is_empty() {
        if found_images.len() > state.config.dlp.vision.max_images_per_request {
            return Err((
                "dlp:vision_too_many_images",
                format!(
                    "request contains {} images (exceeds max_images_per_request={})",
                    found_images.len(),
                    state.config.dlp.vision.max_images_per_request
                ),
            ));
        }

        let eff_action = dlp_override
            .and_then(|o| o.vision_action)
            .unwrap_or(state.config.dlp.vision.action);
        let eff_block_urls = dlp_override
            .and_then(|o| o.block_external_image_urls)
            .unwrap_or_else(|| {
                state
                    .config
                    .dlp
                    .vision
                    .effective_block_external_urls(state.config.server.profile)
            });

        for img in found_images {
            match img {
                InlineImagePart::ExternalUrl { url } => {
                    if eff_action == VisionDlpAction::Block {
                        return Err((
                            "dlp:vision_blocked",
                            "image uploads are blocked by active [dlp.vision] policy".to_string(),
                        ));
                    }
                    if eff_block_urls {
                        return Err((
                            "dlp:vision_external_url_blocked",
                            format!(
                                "remote image URL blocked by DLP (uninspectable external image): {url}"
                            ),
                        ));
                    }
                    if state.config.dlp.vision.arm_untrusted_taint_on_image {
                        let _ = state.policy.evaluate_ingress(
                            session_id,
                            "tool",
                            Some("vision_external_image"),
                            "",
                            &[],
                            None,
                        );
                    }
                }
                InlineImagePart::Base64 { media_type, data } => {
                    let max_b64 = ((state.config.dlp.vision.max_image_bytes * 4) / 3) + 64;
                    if data.len() > max_b64 {
                        return Err((
                            "dlp:vision_too_large",
                            format!(
                                "inline image base64 payload exceeds max_image_bytes ({})",
                                state.config.dlp.vision.max_image_bytes
                            ),
                        ));
                    }
                    let cleaned: String = data.chars().filter(|c| !c.is_whitespace()).collect();
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(&cleaned)
                        .or_else(|_| {
                            base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned)
                        })
                        .map_err(|e| {
                            (
                                "dlp:vision_invalid_base64",
                                format!("invalid base64 image payload: {e}"),
                            )
                        })?;

                    let ocr_engine = state.current_ocr();
                    match evaluate_image_dlp(
                        media_type.as_deref(),
                        &bytes,
                        &tier0,
                        state.semantic.as_ref(),
                        ocr_engine.as_ref(),
                        &state.config.dlp,
                        dlp_override,
                        state.config.server.profile,
                        inj_thresh,
                    )
                    .await
                    {
                        VisionDlpVerdict::Block { rule, reason } => return Err((rule, reason)),
                        VisionDlpVerdict::Allow {
                            detected_kinds,
                            arm_untrusted_taint,
                            ..
                        } => {
                            if !detected_kinds.is_empty() || arm_untrusted_taint {
                                let _ = state.policy.evaluate_ingress(
                                    session_id,
                                    if arm_untrusted_taint { "tool" } else { "user" },
                                    Some("vision_image"),
                                    "",
                                    &detected_kinds,
                                    None,
                                );
                            }
                            for k in detected_kinds {
                                if !all_kinds.contains(&k) {
                                    all_kinds.push(k);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Inspect inline non-image documents (PDF, DOCX, XLSX, PPTX, CSV, JSON)
    for (filename, media_type, b64_data) in found_docs {
        // Bound raw base64 size before allocating decoded buffer
        let max_b64 = ((state.config.dlp.max_document_bytes * 4) / 3) + 64;
        if b64_data.len() > max_b64 {
            return Err((
                "dlp:document_too_large",
                format!(
                    "inline attachment base64 payload exceeds DLP limit ({} bytes)",
                    state.config.dlp.max_document_bytes
                ),
            ));
        }

        let cleaned: String = b64_data.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&cleaned))
            .map_err(|e| {
                (
                    "dlp:unreadable_attachment",
                    format!("invalid base64 attachment payload: {e}"),
                )
            })?;

        match evaluate_document_dlp(
            filename.as_deref(),
            media_type.as_deref(),
            &bytes,
            &tier0,
            state.semantic.as_ref(),
            &state.config.dlp,
            dlp_override,
            state.config.server.profile,
            inj_thresh,
        )
        .await
        {
            DlpVerdict::Block { rule, reason } => return Err((rule, reason)),
            DlpVerdict::Allow { detected_kinds, .. } => {
                // Arm IFC Confidential taint if document carried PII + Untrusted if document XPIA scan is enabled
                if !detected_kinds.is_empty() || state.config.dlp.scan_documents_for_xpia {
                    let _ = state.policy.evaluate_ingress(
                        session_id,
                        "tool",
                        filename.as_deref().or(Some("inline_attachment")),
                        "",
                        &detected_kinds,
                        None,
                    );
                }
                for k in detected_kinds {
                    if !all_kinds.contains(&k) {
                        all_kinds.push(k);
                    }
                }
            }
        }
    }

    Ok(all_kinds)
}

enum InlineImagePart {
    Base64 {
        media_type: Option<String>,
        data: String,
    },
    ExternalUrl {
        url: String,
    },
}

fn collect_inline_attachments(
    val: &Value,
    out_docs: &mut Vec<(Option<String>, Option<String>, String)>,
    out_images: &mut Vec<InlineImagePart>,
    depth: usize,
) {
    if depth > 16 || (out_docs.len() >= 16 && out_images.len() >= 16) {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_inline_attachments(item, out_docs, out_images, depth + 1);
            }
        }
        Value::Object(map) => {
            let ty = map.get("type").and_then(Value::as_str);

            // 1. Anthropic `{"type": "document", "source": {"type": "base64", "media_type": ..., "data": ...}}`
            if ty == Some("document")
                && let Some(src) = map.get("source").and_then(Value::as_object)
                && src.get("type").and_then(Value::as_str) == Some("base64")
                && let Some(data) = src.get("data").and_then(Value::as_str)
            {
                let mime = src
                    .get("media_type")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let fname = map
                    .get("title")
                    .or_else(|| map.get("filename"))
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                out_docs.push((fname, mime, data.to_string()));
                return;
            }

            // 2. Anthropic `{"type": "image", "source": {"type": "base64" | "url", ...}}`
            if ty == Some("image")
                && let Some(src) = map.get("source").and_then(Value::as_object)
            {
                match src.get("type").and_then(Value::as_str) {
                    Some("base64") => {
                        if let Some(data) = src.get("data").and_then(Value::as_str) {
                            let mime = src
                                .get("media_type")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            out_images.push(InlineImagePart::Base64 {
                                media_type: mime,
                                data: data.to_string(),
                            });
                            return;
                        }
                    }
                    Some("url") => {
                        if let Some(url) = src.get("url").and_then(Value::as_str) {
                            out_images.push(InlineImagePart::ExternalUrl {
                                url: url.to_string(),
                            });
                            return;
                        }
                    }
                    _ => {}
                }
            }

            // 3. OpenAI Chat & Responses `{"type": "image_url" | "input_image", "image_url": {"url": ...} | "..."}`
            if matches!(ty, Some("image_url" | "input_image"))
                && let Some(img_val) = map.get("image_url")
            {
                let url_opt = img_val
                    .as_str()
                    .or_else(|| img_val.as_object().and_then(|o| o.get("url")?.as_str()));
                if let Some(url) = url_opt {
                    if url.starts_with("data:") {
                        let (mime, b64) = parse_data_uri_or_raw_b64(url);
                        out_images.push(InlineImagePart::Base64 {
                            media_type: mime,
                            data: b64,
                        });
                    } else {
                        out_images.push(InlineImagePart::ExternalUrl {
                            url: url.to_string(),
                        });
                    }
                    return;
                }
            }

            // 4. OpenAI Responses / Chat `{"type": "input_file", "filename": ..., "file_data": "data:...;base64,..."}`
            if ty == Some("input_file")
                && let Some(fd) = map.get("file_data").and_then(Value::as_str)
            {
                let fname = map
                    .get("filename")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let (mime, b64) = parse_data_uri_or_raw_b64(fd);
                out_docs.push((fname, mime, b64));
                return;
            }

            // 5. Google Gemini `{"inlineData": {"mimeType": ..., "data": ...}}` (or `inline_data`)
            for key in ["inlineData", "inline_data"] {
                if let Some(inline) = map.get(key).and_then(Value::as_object)
                    && let Some(data) = inline.get("data").and_then(Value::as_str)
                {
                    let mime = inline
                        .get("mimeType")
                        .or_else(|| inline.get("mime_type"))
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    let is_image = mime
                        .as_deref()
                        .is_some_and(|m| m.to_ascii_lowercase().starts_with("image/"));
                    if is_image {
                        out_images.push(InlineImagePart::Base64 {
                            media_type: mime,
                            data: data.to_string(),
                        });
                    } else {
                        out_docs.push((None, mime, data.to_string()));
                    }
                    return;
                }
            }

            for v in map.values() {
                collect_inline_attachments(v, out_docs, out_images, depth + 1);
            }
        }
        _ => {}
    }
}

fn parse_data_uri_or_raw_b64(input: &str) -> (Option<String>, String) {
    if let Some(rest) = input.strip_prefix("data:")
        && let Some((meta, data)) = rest.split_once(',')
    {
        let mime = meta
            .split(';')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        return (mime, data.to_string());
    }
    (None, input.to_string())
}

/// Native OpenAI Files API upload endpoint (`POST /v1/files`, `multipart/form-data`)
/// protected by Document DLP (PDF/DOCX/XLSX/CSV/Zip-Bomb/Bulk-PII/Secret/XPIA).
pub async fn handle_openai_files(
    State(state): State<Arc<GatewayState>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    mtls: Option<Extension<MtlsPeerIdentity>>,
    headers: HeaderMap,
    body_bytes: Bytes,
) -> Response {
    let ingress_start = Instant::now();

    let (identity, _, key_priority, _, key_rpm_limit) =
        match resolve_identity_fast(&state, peer_addr, &headers, mtls.map(|Extension(m)| m)).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    if let Some(rpm) = key_rpm_limit
        && let Err(retry_after) = state.rpm_limiter.check_and_record(&identity.user, rpm)
    {
        return json_error(
            StatusCode::TOO_MANY_REQUESTS,
            format!("rate limit exceeded ({rpm} rpm); retry after {retry_after}s"),
        );
    }

    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    let Some(boundary) = extract_multipart_boundary(&content_type) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "POST /v1/files requires multipart/form-data with a valid boundary".to_string(),
        );
    };

    let files = extract_multipart_file_parts(&body_bytes, &boundary);
    if files.is_empty() {
        return json_error(
            StatusCode::BAD_REQUEST,
            "no file part found in multipart/form-data payload".to_string(),
        );
    }

    let team_policy = identity
        .team
        .as_deref()
        .and_then(|t| state.policy.config().teams.get(t).cloned());
    let dlp_override = team_policy.as_ref().and_then(|tp| tp.dlp.as_ref());
    let tier0 = state.current_tier0();
    let inj_thresh = state.policy.config().injection_block_threshold;
    let session_id = resolve_session_id(&headers, &identity, &Value::Null);
    let req_id = state.telemetry.next_request_id();

    for part in &files {
        match evaluate_document_dlp(
            part.filename.as_deref(),
            part.content_type.as_deref(),
            &part.data,
            &tier0,
            state.semantic.as_ref(),
            &state.config.dlp,
            dlp_override,
            state.config.server.profile,
            inj_thresh,
        )
        .await
        {
            DlpVerdict::Block { rule, reason } => {
                state.telemetry.record_policy_block(false);
                state.telemetry.push_event(
                    EventLevel::Policy,
                    Some(req_id),
                    format!(
                        "#{req_id} BLOCKED /v1/files upload ({:?}) [{rule}]: {reason}",
                        part.filename
                    ),
                );
                state.telemetry.emit_alert(AlertEvent {
                    event_kind: "tier1_attack_blocked".to_string(),
                    severity: "critical".to_string(),
                    title: format!("Document DLP blocked upload ({rule})"),
                    summary: reason.clone(),
                    session_id: Some(session_id.clone()),
                    actor: Some(identity.display_actor()),
                    rule: Some(rule.to_string()),
                    target: part.filename.clone(),
                    timestamp: chrono::Utc::now(),
                });
                state.telemetry.start_request(
                    req_id,
                    &identity,
                    "files-upload".to_string(),
                    "dlp-guard".to_string(),
                    state.config.routing.default_mode.clone(),
                    key_priority,
                    false,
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
                return policy_blocked_error(rule, &reason, "deny");
            }
            DlpVerdict::Allow { detected_kinds, .. } => {
                if !detected_kinds.is_empty() {
                    let _ = state.policy.evaluate_ingress(
                        &session_id,
                        "tool",
                        part.filename.as_deref(),
                        "",
                        &detected_kinds,
                        None,
                    );
                }
            }
        }
    }

    // All uploaded file parts passed Document DLP -> forward untouched multipart payload to default upstream
    let (up_name, up_cfg) = state.config.resolve_upstream("default");
    let upstream_url = format!("{}/v1/files", up_cfg.base_url.trim_end_matches('/'));

    state.telemetry.start_request(
        req_id,
        &identity,
        "files-upload".to_string(),
        up_name.to_string(),
        state.config.routing.default_mode.clone(),
        key_priority,
        false,
        ingress_start.elapsed().as_micros() as u64,
        0,
        0,
        0,
    );

    let mut req_builder = state
        .http_client
        .post(&upstream_url)
        .timeout(Duration::from_millis(up_cfg.request_timeout_ms))
        .header(header::CONTENT_TYPE, content_type)
        .body(body_bytes);
    if let Some(ref key) = up_cfg.resolved_api_key() {
        req_builder = req_builder.bearer_auth(key);
    }

    match req_builder.send().await {
        Ok(resp) => {
            let status = resp.status();
            let ct = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string();
            let bytes = resp.bytes().await.unwrap_or_default();
            state.telemetry.finish_request(
                req_id,
                status.as_u16(),
                if status.is_success() {
                    RequestPhase::Completed
                } else {
                    RequestPhase::Error
                },
                0,
                0,
                0,
                0,
                None,
                ingress_start.elapsed().as_millis() as u64,
                None,
                None,
                None,
            );
            Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| {
                    json_error(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "failed to build /v1/files response".to_string(),
                    )
                })
        }
        Err(err) => {
            let msg = format!("upstream '{up_name}' unreachable for /v1/files: {err}");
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
            json_error(StatusCode::BAD_GATEWAY, msg)
        }
    }
}

struct MultipartFilePart {
    filename: Option<String>,
    content_type: Option<String>,
    data: Vec<u8>,
}

fn extract_multipart_boundary(content_type: &str) -> Option<String> {
    if !content_type.to_ascii_lowercase().contains("multipart/form-data") {
        return None;
    }
    for param in content_type.split(';').skip(1) {
        let trimmed = param.trim();
        if let Some(rest) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let b = rest.trim().trim_matches('"');
            if !b.is_empty() {
                return Some(b.to_string());
            }
        }
    }
    None
}

fn extract_multipart_file_parts(body: &[u8], boundary: &str) -> Vec<MultipartFilePart> {
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = Vec::new();

    // Find all boundary positions cleanly on raw bytes (binary-safe for PDF/DOCX!)
    let mut positions = Vec::new();
    let mut pos = 0usize;
    while pos + delim.len() <= body.len() {
        if let Some(rel) = find_subslice(&body[pos..], &delim) {
            positions.push(pos + rel);
            pos = pos + rel + delim.len();
        } else {
            break;
        }
    }

    for pair in positions.windows(2) {
        let mut start = pair[0] + delim.len();
        let mut end = pair[1];
        if start >= end {
            continue;
        }
        // Skip leading CRLF after boundary
        if body[start..].starts_with(b"\r\n") {
            start += 2;
        } else if body[start..].starts_with(b"\n") {
            start += 1;
        }
        // Trim trailing CRLF before next boundary
        if end >= start + 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= start + 1 && body[end - 1] == b'\n' {
            end -= 1;
        }
        if start >= end {
            continue;
        }
        let slice = &body[start..end];
        let (hdr_bytes, data_bytes) = if let Some(idx) = find_subslice(slice, b"\r\n\r\n") {
            (&slice[..idx], &slice[idx + 4..])
        } else if let Some(idx) = find_subslice(slice, b"\n\n") {
            (&slice[..idx], &slice[idx + 2..])
        } else {
            continue;
        };

        let hdr_str = String::from_utf8_lossy(hdr_bytes);
        let mut is_file = false;
        let mut filename = None;
        let mut content_type = None;

        for line in hdr_str.lines() {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("content-disposition:") {
                if let Some(fn_pos) = line.find("filename=") {
                    let rest = &line[fn_pos + 9..];
                    let val = if let Some(stripped) = rest.strip_prefix('"') {
                        stripped.split('"').next().unwrap_or("")
                    } else {
                        rest.split(';').next().unwrap_or("").trim()
                    };
                    if !val.is_empty() {
                        filename = Some(val.to_string());
                        is_file = true;
                    }
                } else if lower.contains("name=\"file\"") || lower.contains("name=file") {
                    is_file = true;
                }
            } else if lower.starts_with("content-type:") {
                if let Some((_, v)) = line.split_once(':') {
                    let trimmed = v.trim();
                    if !trimmed.is_empty() {
                        content_type = Some(trimmed.to_string());
                    }
                }
            }
        }

        if is_file {
            parts.push(MultipartFilePart {
                filename,
                content_type,
                data: data_bytes.to_vec(),
            });
        }
    }

    parts
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}
