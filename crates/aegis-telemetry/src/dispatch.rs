use std::time::Duration;

use aegis_core::{AlertSinkConfig, AlertSinkKind, AlertsConfig, SiemConfig, SiemFormat, SiemSink};
use chrono::{DateTime, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::metrics::AuditRecord;

/// Anonymized real-time security alert dispatched to SOC webhooks, Slack, or MS Teams.
/// Never carries plaintext PII.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub event_kind: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// Computes standard RFC 2104 HMAC-SHA256 lowercase hex digest for webhook signing.
pub fn sign_hmac_sha256_hex(secret: &str, payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, payload);
    tag.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Formats an `AuditRecord` (zero plaintext PII) into RFC5424 Syslog + ArcSight CEF:0
/// compatible with Wazuh, QRadar, ArcSight, and Sentinel CEF collectors.
pub fn format_cef_syslog(rec: &AuditRecord) -> String {
    let rule = rec.policy_rule.as_deref().unwrap_or("gateway:allow");
    let decision = rec.policy_decision.as_deref().unwrap_or("allow");
    let severity = if rec.status_code == 403 || decision == "deny" || decision == "forbidden" {
        8
    } else if rec.status_code == 401 || decision == "unauthorized" {
        7
    } else if decision == "require_hitl" {
        6
    } else if rec.redacted_entities > 0 {
        4
    } else {
        2
    };

    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('|', "\\|")
            .replace('\n', " ")
            .replace('\r', " ")
    };
    let esc_ext = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('=', "\\=")
            .replace('\n', " ")
            .replace('\r', " ")
    };

    let ts = rec.timestamp.to_rfc3339();
    let hash_short = rec
        .entry_hash
        .as_deref()
        .map(|h| &h[..h.len().min(16)])
        .unwrap_or("none");

    format!(
        "<134>1 {ts} aegis-gw aegis-gw - - - CEF:0|Aegis|Aegis-GW|{}|{}|{}|{}|seq={} src={} suser={} act={} cs1Label=upstream cs1={} cs2Label=model cs2={} cn1Label=redactedPii cn1={} cn2Label=statusCode cn2={} cs3Label=blake3Hash cs3={}",
        env!("CARGO_PKG_VERSION"),
        esc(rule),
        esc(decision),
        severity,
        rec.seq,
        esc_ext(&rec.source_addr),
        esc_ext(&rec.user),
        esc_ext(decision),
        esc_ext(&rec.upstream),
        esc_ext(&rec.model),
        rec.redacted_entities,
        rec.status_code,
        hash_short,
    )
}

/// Spawns a bounded, non-blocking SIEM forwarder task. Returns `None` if SIEM is disabled.
pub fn spawn_siem_dispatcher(cfg: SiemConfig) -> Option<mpsc::Sender<AuditRecord>> {
    if !cfg.enabled || cfg.endpoint.trim().is_empty() {
        return None;
    }
    let (tx, mut rx) = mpsc::channel::<AuditRecord>(1024);
    let timeout = Duration::from_millis(cfg.timeout_ms.max(500));
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .ok()?;
    let token = cfg.resolved_token();

    tokio::spawn(async move {
        while let Some(rec) = rx.recv().await {
            match cfg.sink {
                SiemSink::HttpHec => {
                    let mut req = client.post(&cfg.endpoint);
                    if let Some(ref tok) = token {
                        req = req.header("Authorization", format!("Splunk {tok}"));
                    }
                    let res = match cfg.format {
                        SiemFormat::Json => {
                            let body = json!({
                                "time": rec.timestamp.timestamp(),
                                "sourcetype": "aegis:gw:audit",
                                "source": "aegis-gw",
                                "event": rec,
                            });
                            req.json(&body).send().await
                        }
                        SiemFormat::Cef => {
                            let line = format_cef_syslog(&rec);
                            req.header("Content-Type", "text/plain; charset=utf-8")
                                .body(line)
                                .send()
                                .await
                        }
                    };
                    if let Err(err) = res {
                        tracing::warn!("SIEM HTTP delivery failed ({}): {err}", cfg.endpoint);
                    }
                }
                SiemSink::SyslogUdp => {
                    let payload = match cfg.format {
                        SiemFormat::Cef => format_cef_syslog(&rec),
                        SiemFormat::Json => serde_json::to_string(&rec).unwrap_or_default(),
                    };
                    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                        if let Err(err) = sock.send_to(payload.as_bytes(), &cfg.endpoint).await {
                            tracing::warn!("SIEM UDP delivery failed ({}): {err}", cfg.endpoint);
                        }
                    }
                }
                SiemSink::SyslogTcp => {
                    let mut payload = match cfg.format {
                        SiemFormat::Cef => format_cef_syslog(&rec),
                        SiemFormat::Json => serde_json::to_string(&rec).unwrap_or_default(),
                    };
                    payload.push('\n');
                    match tokio::time::timeout(timeout, TcpStream::connect(&cfg.endpoint)).await {
                        Ok(Ok(mut stream)) => {
                            if let Err(err) = stream.write_all(payload.as_bytes()).await {
                                tracing::warn!("SIEM TCP write failed ({}): {err}", cfg.endpoint);
                            }
                        }
                        _ => {
                            tracing::warn!("SIEM TCP connect failed ({})", cfg.endpoint);
                        }
                    }
                }
            }
        }
    });

    Some(tx)
}

/// Spawns a bounded, non-blocking SOC Alert dispatcher supporting HMAC-signed Webhooks,
/// Slack Block Kit, and MS Teams Adaptive Cards with exponential backoff retries.
pub fn spawn_alert_dispatcher(cfg: AlertsConfig) -> Option<mpsc::Sender<AlertEvent>> {
    if !cfg.enabled || cfg.sinks.is_empty() {
        return None;
    }
    let (tx, mut rx) = mpsc::channel::<AlertEvent>(256);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
        .ok()?;
    let public_url = cfg.control_plane_public_url.clone();
    let sinks = cfg.sinks;

    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            for sink in &sinks {
                if !sink.matches_event(&event.event_kind) {
                    continue;
                }
                deliver_alert_with_retry(&client, sink, &event, public_url.as_deref()).await;
            }
        }
    });

    Some(tx)
}

async fn deliver_alert_with_retry(
    client: &reqwest::Client,
    sink: &AlertSinkConfig,
    event: &AlertEvent,
    public_url: Option<&str>,
) {
    let payload_val = build_alert_payload(sink.kind, event, public_url);
    let body_bytes = match serde_json::to_vec(&payload_val) {
        Ok(b) => b,
        Err(_) => return,
    };

    let attempts = sink.max_retries.max(1);
    for attempt in 0..attempts {
        let mut req = client
            .post(&sink.url)
            .header("Content-Type", "application/json")
            .header("X-Aegis-Event", &event.event_kind)
            .header("X-Aegis-Timestamp", event.timestamp.to_rfc3339());

        if sink.kind == AlertSinkKind::Webhook
            && let Some(secret) = sink.resolved_hmac_secret()
        {
            let sig = sign_hmac_sha256_hex(&secret, &body_bytes);
            req = req.header("X-Aegis-Signature-256", format!("sha256={sig}"));
        }

        match req.body(body_bytes.clone()).send().await {
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => {
                tracing::warn!(
                    "Alert sink '{}' returned HTTP {} (attempt {}/{})",
                    sink.name,
                    resp.status(),
                    attempt + 1,
                    attempts
                );
            }
            Err(err) => {
                tracing::warn!(
                    "Alert sink '{}' delivery error (attempt {}/{}): {err}",
                    sink.name,
                    attempt + 1,
                    attempts
                );
            }
        }

        if attempt + 1 < attempts {
            let backoff_ms = 200u64 * (1u64 << attempt.min(4));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }
}

fn build_alert_payload(
    kind: AlertSinkKind,
    event: &AlertEvent,
    public_url: Option<&str>,
) -> serde_json::Value {
    match kind {
        AlertSinkKind::Webhook => json!({
            "source": "aegis-gw",
            "event": event,
            "control_plane_url": public_url,
        }),
        AlertSinkKind::Slack => {
            let mut text = format!(
                "*[Aegis-GW | {}]* {}\n{}\n• *Evento:* `{}` · *Regla:* `{}` · *Actor:* `{}`",
                event.severity.to_uppercase(),
                event.title,
                event.summary,
                event.event_kind,
                event.rule.as_deref().unwrap_or("-"),
                event.actor.as_deref().unwrap_or("-"),
            );
            if let Some(url) = public_url {
                text.push_str(&format!("\n• *Consola SOC:* <{url}|Abrir Aegis-GW>"));
            }
            json!({
                "text": format!("[Aegis-GW] {}: {}", event.title, event.summary),
                "blocks": [
                    {
                        "type": "section",
                        "text": { "type": "mrkdwn", "text": text }
                    }
                ]
            })
        }
        AlertSinkKind::Teams => {
            let mut body = vec![
                json!({
                    "type": "TextBlock",
                    "size": "Medium",
                    "weight": "Bolder",
                    "text": format!("[Aegis-GW | {}] {}", event.severity.to_uppercase(), event.title)
                }),
                json!({
                    "type": "TextBlock",
                    "wrap": true,
                    "text": event.summary
                }),
                json!({
                    "type": "FactSet",
                    "facts": [
                        { "title": "Event", "value": event.event_kind },
                        { "title": "Rule", "value": event.rule.as_deref().unwrap_or("-") },
                        { "title": "Actor", "value": event.actor.as_deref().unwrap_or("-") },
                        { "title": "Target", "value": event.target.as_deref().unwrap_or("-") }
                    ]
                }),
            ];
            if let Some(url) = public_url {
                body.push(json!({
                    "type": "TextBlock",
                    "wrap": true,
                    "text": format!("SOC Console: {url}")
                }));
            }
            json!({
                "type": "message",
                "attachments": [{
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": body
                    }
                }]
            })
        }
    }
}
