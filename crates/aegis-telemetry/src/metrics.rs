use std::collections::{BTreeMap, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use aegis_core::{AegisConfig, ClientIdentity, GatewayMode, Priority};
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, mpsc};
use crate::audit::{resume_chain_state, seal_audit_record};
use crate::dispatch::{AlertEvent, spawn_alert_dispatcher, spawn_siem_dispatcher};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionSummary {
    pub kind: String,
    pub placeholder: String,
    pub source: String,
    pub original_len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TraceDiffRecord {
    #[zeroize(skip)]
    pub request_id: u64,
    #[zeroize(skip)]
    pub mode: GatewayMode,
    pub session_id: String,
    #[zeroize(skip)]
    pub tier0_us: u64,
    #[zeroize(skip)]
    pub vault_us: u64,
    pub original_prompt: String,
    pub anonymized_prompt: String,
    pub raw_llm_output: String,
    pub rehydrated_output: String,
    #[zeroize(skip)]
    pub redactions: Vec<RedactionSummary>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum RequestPhase {
    Queued,
    Prefill,
    Streaming,
    Completed,
    Error,
    Rejected,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum EventLevel {
    Info,
    Queue,
    Route,
    Policy,
    Anon,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlEvent {
    pub timestamp: DateTime<Utc>,
    pub level: EventLevel,
    pub request_id: Option<u64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestSnapshot {
    pub id: u64,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub phase: RequestPhase,
    pub status_code: Option<u16>,
    pub model: String,
    pub upstream: String,
    pub mode: GatewayMode,
    pub priority: Priority,
    pub stream: bool,
    pub source_addr: String,
    pub actor: String,
    pub user: String,
    pub auth_source: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    pub output_tokens: u64,
    pub queue_wait_ms: u64,
    pub ttft_ms: Option<u64>,
    pub total_ms: u64,
    pub decode_tok_s: Option<f64>,
    pub tpot_ms: Option<f64>,
    pub gateway_overhead_us: u64,
    #[serde(default)]
    pub tier0_us: u64,
    #[serde(default)]
    pub vault_us: u64,
    pub redacted_entities: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    #[serde(default)]
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_hash: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub request_id: u64,
    pub source_addr: String,
    pub user: String,
    pub auth_source: String,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub upstream: String,
    pub model: String,
    pub mode: GatewayMode,
    pub priority: Priority,
    pub stream: bool,
    pub status_code: u16,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub reasoning_tokens: u64,
    pub output_tokens: u64,
    pub queue_wait_ms: u64,
    pub ttft_ms: Option<u64>,
    pub total_ms: u64,
    pub decode_tok_s: Option<f64>,
    pub gateway_overhead_us: u64,
    #[serde(default)]
    pub tier0_us: u64,
    #[serde(default)]
    pub vault_us: u64,
    pub redacted_entities: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_rule: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engagement_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamMetricsSnapshot {
    pub name: String,
    pub base_url: String,
    pub max_in_flight: usize,
    pub in_flight: u64,
    pub queued: u64,
    pub total_requests: u64,
    pub total_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySnapshot {
    pub version: String,
    pub uptime_secs: u64,
    pub data_bind: String,
    pub admin_bind: String,
    pub default_mode: GatewayMode,
    pub rss_mib: f64,
    pub vram_mib: f64,
    pub total_requests: u64,
    pub total_errors: u64,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_reasoning_tokens: u64,
    pub total_redacted_entities: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub hybrid_diverts: u64,
    #[serde(default)]
    pub policy_blocks: u64,
    #[serde(default)]
    pub trifecta_blocks: u64,
    pub avg_decode_tok_s: f64,
    pub p50_ttft_ms: u64,
    pub p99_ttft_ms: u64,
    pub p99_overhead_us: u64,
    pub tok_s_history: Vec<f64>,
    pub upstreams: Vec<UpstreamMetricsSnapshot>,
    pub active_requests: Vec<RequestSnapshot>,
    pub recent_requests: Vec<RequestSnapshot>,
    pub recent_events: Vec<ControlEvent>,
}

struct UpstreamCounters {
    base_url: String,
    max_in_flight: usize,
    in_flight: AtomicU64,
    queued: AtomicU64,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
}

pub struct TelemetryStore {
    started_at: Instant,
    data_bind: String,
    admin_bind: String,
    default_mode: GatewayMode,
    next_id: AtomicU64,
    total_requests: AtomicU64,
    total_errors: AtomicU64,
    total_prompt_tokens: AtomicU64,
    total_completion_tokens: AtomicU64,
    total_reasoning_tokens: AtomicU64,
    total_redacted_entities: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    hybrid_diverts: AtomicU64,
    policy_blocks: AtomicU64,
    trifecta_blocks: AtomicU64,
    upstreams: BTreeMap<String, UpstreamCounters>,
    active_requests: DashMap<u64, RequestSnapshot>,
    recent_requests: RwLock<VecDeque<RequestSnapshot>>,
    recent_requests_cap: usize,
    recent_events: RwLock<VecDeque<ControlEvent>>,
    recent_events_cap: usize,
    tok_s_history: RwLock<VecDeque<f64>>,
    ttft_samples: RwLock<VecDeque<u64>>,
    overhead_samples: RwLock<VecDeque<u64>>,
    inspect_local: bool,
    traces: RwLock<VecDeque<TraceDiffRecord>>,
    traces_cap: usize,
    live_tx: broadcast::Sender<String>,
    audit_tx: Option<mpsc::UnboundedSender<AuditRecord>>,
    alert_tx: Option<mpsc::Sender<AlertEvent>>,
}

impl TelemetryStore {
    pub fn new(config: &AegisConfig) -> Self {
        let mut upstreams = BTreeMap::new();
        for (name, up) in &config.upstreams {
            upstreams.insert(
                name.clone(),
                UpstreamCounters {
                    base_url: up.base_url.clone(),
                    max_in_flight: up.max_in_flight,
                    in_flight: AtomicU64::new(0),
                    queued: AtomicU64::new(0),
                    total_requests: AtomicU64::new(0),
                    total_errors: AtomicU64::new(0),
                },
            );
        }

        let (live_tx, _) = broadcast::channel(256);

        let hash_chain = config.telemetry.audit_hash_chain;
        let max_bytes = config.telemetry.audit_max_bytes;
        let siem_tx = spawn_siem_dispatcher(config.telemetry.siem.clone());
        let alert_tx = spawn_alert_dispatcher(config.alerts.clone());
        let audit_tx = config
            .telemetry
            .audit_jsonl_path
            .as_ref()
            .filter(|p| !p.trim().is_empty())
            .map(|path| spawn_audit_writer(path.clone(), hash_chain, max_bytes, siem_tx.clone()))
            .or_else(|| {
                // Even if local disk audit is disabled, still forward audit records to SIEM if configured
                siem_tx.map(spawn_siem_only_bridge)
            });

        Self {
            started_at: Instant::now(),
            data_bind: config.server.data_bind.to_string(),
            admin_bind: config.server.admin_bind.to_string(),
            default_mode: config.routing.default_mode.clone(),
            next_id: AtomicU64::new(1),
            total_requests: AtomicU64::new(0),
            total_errors: AtomicU64::new(0),
            total_prompt_tokens: AtomicU64::new(0),
            total_completion_tokens: AtomicU64::new(0),
            total_reasoning_tokens: AtomicU64::new(0),
            total_redacted_entities: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            hybrid_diverts: AtomicU64::new(0),
            policy_blocks: AtomicU64::new(0),
            trifecta_blocks: AtomicU64::new(0),
            upstreams,
            active_requests: DashMap::new(),
            recent_requests: RwLock::new(VecDeque::with_capacity(
                config.telemetry.recent_requests_capacity,
            )),
            recent_requests_cap: config.telemetry.recent_requests_capacity.max(10),
            recent_events: RwLock::new(VecDeque::with_capacity(
                config.telemetry.recent_events_capacity,
            )),
            recent_events_cap: config.telemetry.recent_events_capacity.max(10),
            tok_s_history: RwLock::new(VecDeque::with_capacity(64)),
            ttft_samples: RwLock::new(VecDeque::with_capacity(256)),
            overhead_samples: RwLock::new(VecDeque::with_capacity(256)),
            inspect_local: config.telemetry.inspect_local,
            traces: RwLock::new(VecDeque::with_capacity(
                config.telemetry.inspect_trace_capacity,
            )),
            traces_cap: config.telemetry.inspect_trace_capacity.max(5),
            live_tx,
            audit_tx,
            alert_tx,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<String> {
        self.live_tx.subscribe()
    }

    pub fn next_request_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn record_cache_lookup(&self, hit: bool) {
        if hit {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn record_hybrid_divert(&self) {
        self.hybrid_diverts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_policy_block(&self, is_trifecta: bool) {
        self.policy_blocks.fetch_add(1, Ordering::Relaxed);
        if is_trifecta {
            self.trifecta_blocks.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn set_request_policy(&self, id: u64, decision: String, rule: Option<String>) {
        if let Some(mut req) = self.active_requests.get_mut(&id) {
            req.policy_decision = Some(decision);
            req.policy_rule = rule;
        }
    }

    pub fn set_request_engagement(&self, id: u64, engagement_id: Option<String>) {
        if let Some(eng) = engagement_id
            && let Some(mut req) = self.active_requests.get_mut(&id)
        {
            req.engagement_id = Some(eng);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_request(
        &self,
        id: u64,
        identity: &ClientIdentity,
        model: String,
        upstream: String,
        mode: GatewayMode,
        priority: Priority,
        stream: bool,
        gateway_overhead_us: u64,
        tier0_us: u64,
        vault_us: u64,
        redacted_entities: u32,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if let Some(up) = self.upstreams.get(&upstream) {
            up.total_requests.fetch_add(1, Ordering::Relaxed);
        }

        let snap = RequestSnapshot {
            id,
            started_at: Utc::now(),
            finished_at: None,
            phase: RequestPhase::Queued,
            status_code: None,
            model,
            upstream,
            mode,
            priority,
            stream,
            source_addr: identity.display_address(),
            actor: identity.display_actor(),
            user: identity.user.clone(),
            auth_source: identity.auth_source.as_str().to_string(),
            process_name: identity
                .local_peer
                .as_ref()
                .and_then(|p| p.process_name.clone()),
            pid: identity.local_peer.as_ref().and_then(|p| p.pid),
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: 0,
            output_tokens: 0,
            queue_wait_ms: 0,
            ttft_ms: None,
            total_ms: 0,
            decode_tok_s: None,
            tpot_ms: None,
            gateway_overhead_us,
            tier0_us,
            vault_us,
            redacted_entities,
            policy_decision: Some("allow".to_string()),
            policy_rule: None,
            engagement_id: None,
            error: None,
        };
        self.active_requests.insert(id, snap);
        self.record_overhead(gateway_overhead_us);
        self.broadcast_snapshot();
    }

    pub fn record_trace_prompt(&self, record: TraceDiffRecord) {
        if !self.inspect_local {
            return;
        }
        if let Ok(mut guard) = self.traces.write() {
            if guard.len() >= self.traces_cap {
                guard.pop_back();
            }
            guard.push_front(record);
        }
    }

    pub fn update_trace_response(&self, id: u64, raw_llm_output: String, rehydrated_output: String) {
        if !self.inspect_local {
            return;
        }
        if let Ok(mut guard) = self.traces.write()
            && let Some(rec) = guard.iter_mut().find(|r| r.request_id == id)
        {
            rec.raw_llm_output = raw_llm_output;
            rec.rehydrated_output = rehydrated_output;
        }
    }

    pub fn get_trace(&self, id: u64) -> Option<TraceDiffRecord> {
        if !self.inspect_local {
            return None;
        }
        self.traces
            .read()
            .ok()?
            .iter()
            .find(|r| r.request_id == id)
            .cloned()
    }

    pub fn set_upstream_queued(&self, upstream: &str, delta: i64) {
        if let Some(up) = self.upstreams.get(upstream) {
            if delta >= 0 {
                up.queued.fetch_add(delta as u64, Ordering::Relaxed);
            } else {
                let dec = (-delta) as u64;
                let _ = up
                    .queued
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                        Some(v.saturating_sub(dec))
                    });
            }
        }
    }

    pub fn set_upstream_inflight(&self, upstream: &str, delta: i64) {
        if let Some(up) = self.upstreams.get(upstream) {
            if delta >= 0 {
                up.in_flight.fetch_add(delta as u64, Ordering::Relaxed);
            } else {
                let dec = (-delta) as u64;
                let _ =
                    up.in_flight
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                            Some(v.saturating_sub(dec))
                        });
            }
        }
    }

    pub fn mark_prefill(&self, id: u64, queue_wait_ms: u64) {
        if let Some(mut req) = self.active_requests.get_mut(&id) {
            req.phase = RequestPhase::Prefill;
            req.queue_wait_ms = queue_wait_ms;
        }
        self.broadcast_snapshot();
    }

    /// Patches local Linux peer attribution asynchronously (from `spawn_blocking`)
    /// into either an active or already-completed request snapshot so `/proc` scans
    /// never add latency to the critical request hot path.
    pub fn enrich_local_peer(&self, id: u64, peer: aegis_core::LocalPeerInfo) {
        let user = peer
            .username
            .clone()
            .unwrap_or_else(|| format!("uid:{}", peer.uid));
        let actor = match (&peer.process_name, peer.pid) {
            (Some(p), Some(pid)) => format!("{user} [{p}:{pid}]"),
            (Some(p), None) => format!("{user} [{p}]"),
            _ => format!("{user} (uid:{})", peer.uid),
        };

        if let Some(mut req) = self.active_requests.get_mut(&id) {
            if req.auth_source == "anonymous" || req.auth_source == "local_proc_uid" {
                req.user = user.clone();
                req.auth_source = "local_proc_uid".to_string();
            }
            req.actor = actor.clone();
            req.process_name = peer.process_name.clone();
            req.pid = peer.pid;
            drop(req);
            self.broadcast_snapshot();
            return;
        }

        if let Ok(mut recent) = self.recent_requests.write() {
            if let Some(req) = recent.iter_mut().find(|r| r.id == id) {
                if req.auth_source == "anonymous" || req.auth_source == "local_proc_uid" {
                    req.user = user;
                    req.auth_source = "local_proc_uid".to_string();
                }
                req.actor = actor;
                req.process_name = peer.process_name;
                req.pid = peer.pid;
            }
        }
        self.broadcast_snapshot();
    }

    pub fn update_streaming_progress(
        &self,
        id: u64,
        ttft_ms: u64,
        prompt_tokens: u64,
        completion_tokens: u64,
        reasoning_tokens: u64,
        output_tokens: u64,
        decode_tok_s: Option<f64>,
        total_ms: u64,
    ) {
        if let Some(mut req) = self.active_requests.get_mut(&id) {
            req.phase = RequestPhase::Streaming;
            if req.ttft_ms.is_none() {
                req.ttft_ms = Some(ttft_ms);
            }
            if prompt_tokens > 0 {
                req.prompt_tokens = prompt_tokens;
            }
            req.completion_tokens = completion_tokens;
            req.reasoning_tokens = reasoning_tokens;
            req.output_tokens = output_tokens;
            req.decode_tok_s = decode_tok_s;
            req.total_ms = total_ms;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn finish_request(
        &self,
        id: u64,
        status_code: u16,
        phase: RequestPhase,
        prompt_tokens: u64,
        completion_tokens: u64,
        reasoning_tokens: u64,
        output_tokens: u64,
        ttft_ms: Option<u64>,
        total_ms: u64,
        decode_tok_s: Option<f64>,
        tpot_ms: Option<f64>,
        error: Option<String>,
    ) {
        let Some((_, mut req)) = self.active_requests.remove(&id) else {
            return;
        };

        req.finished_at = Some(Utc::now());
        req.status_code = Some(status_code);
        req.phase = phase;
        req.prompt_tokens = prompt_tokens;
        req.completion_tokens = completion_tokens;
        req.reasoning_tokens = reasoning_tokens;
        req.output_tokens = output_tokens;
        req.ttft_ms = ttft_ms.or(req.ttft_ms);
        req.total_ms = total_ms;
        req.decode_tok_s = decode_tok_s;
        req.tpot_ms = tpot_ms;
        req.error = error.clone();

        if phase == RequestPhase::Error || phase == RequestPhase::Rejected {
            self.total_errors.fetch_add(1, Ordering::Relaxed);
            if let Some(up) = self.upstreams.get(&req.upstream) {
                up.total_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        self.total_prompt_tokens
            .fetch_add(prompt_tokens, Ordering::Relaxed);
        self.total_completion_tokens
            .fetch_add(completion_tokens, Ordering::Relaxed);
        self.total_reasoning_tokens
            .fetch_add(reasoning_tokens, Ordering::Relaxed);
        self.total_redacted_entities
            .fetch_add(req.redacted_entities as u64, Ordering::Relaxed);

        if let Some(ttft) = req.ttft_ms {
            if let Ok(mut guard) = self.ttft_samples.write() {
                if guard.len() >= 256 {
                    guard.pop_front();
                }
                guard.push_back(ttft);
            }
        }
        if let Some(tps) = decode_tok_s
            && tps.is_finite()
            && tps > 0.0
        {
            if let Ok(mut guard) = self.tok_s_history.write() {
                if guard.len() >= 60 {
                    guard.pop_front();
                }
                guard.push_back(tps);
            }
        }

        if let Some(ref tx) = self.audit_tx {
            let record = AuditRecord {
                seq: 0,
                prev_hash: None,
                entry_hash: None,
                timestamp: req.finished_at.unwrap_or_else(Utc::now),
                request_id: req.id,
                source_addr: req.source_addr.clone(),
                user: req.user.clone(),
                auth_source: req.auth_source.clone(),
                process_name: req.process_name.clone(),
                pid: req.pid,
                upstream: req.upstream.clone(),
                model: req.model.clone(),
                mode: req.mode.clone(),
                priority: req.priority,
                stream: req.stream,
                status_code,
                prompt_tokens: req.prompt_tokens,
                completion_tokens: req.completion_tokens,
                reasoning_tokens: req.reasoning_tokens,
                output_tokens: req.output_tokens,
                queue_wait_ms: req.queue_wait_ms,
                ttft_ms: req.ttft_ms,
                total_ms: req.total_ms,
                decode_tok_s: req.decode_tok_s,
                gateway_overhead_us: req.gateway_overhead_us,
                tier0_us: req.tier0_us,
                vault_us: req.vault_us,
                redacted_entities: req.redacted_entities,
                policy_decision: req.policy_decision.clone(),
                policy_rule: req.policy_rule.clone(),
                engagement_id: req.engagement_id.clone(),
                error,
            };
            let _ = tx.send(record);
        }

        if let Ok(mut recent) = self.recent_requests.write() {
            if recent.len() >= self.recent_requests_cap {
                recent.pop_back();
            }
            recent.push_front(req);
        }

        self.broadcast_snapshot();
    }

    /// Dispatches a real-time anonymized SOC alert without blocking the request path.
    pub fn emit_alert(&self, event: AlertEvent) {
        if let Some(ref tx) = self.alert_tx {
            let _ = tx.try_send(event);
        }
    }

    /// Appends an immutable Control Plane governance action (HITL decision, MCP unpin, auth failure)
    /// directly into the BLAKE3 hash-chained audit ledger with zero plaintext PII.
    #[allow(clippy::too_many_arguments)]
    pub fn record_admin_audit(
        &self,
        actor: &str,
        auth_source: &str,
        action: &str,
        target: &str,
        outcome: &str,
        status_code: u16,
        detail: Option<String>,
    ) {
        if let Some(ref tx) = self.audit_tx {
            let record = AuditRecord {
                seq: 0,
                prev_hash: None,
                entry_hash: None,
                timestamp: Utc::now(),
                request_id: 0,
                source_addr: "control-plane".to_string(),
                user: actor.to_string(),
                auth_source: auth_source.to_string(),
                process_name: None,
                pid: None,
                upstream: "control-plane".to_string(),
                model: target.to_string(),
                mode: GatewayMode::Passthrough,
                priority: Priority::High,
                stream: false,
                status_code,
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: 0,
                output_tokens: 0,
                queue_wait_ms: 0,
                ttft_ms: None,
                total_ms: 0,
                decode_tok_s: None,
                gateway_overhead_us: 0,
                tier0_us: 0,
                vault_us: 0,
                redacted_entities: 0,
                policy_decision: Some(outcome.to_string()),
                policy_rule: Some(action.to_string()),
                engagement_id: None,
                error: detail,
            };
            let _ = tx.send(record);
        }
    }

    pub fn push_event(&self, level: EventLevel, request_id: Option<u64>, message: String) {
        let ev = ControlEvent {
            timestamp: Utc::now(),
            level,
            request_id,
            message,
        };
        if let Ok(mut events) = self.recent_events.write() {
            if events.len() >= self.recent_events_cap {
                events.pop_back();
            }
            events.push_front(ev);
        }
        self.broadcast_snapshot();
    }

    fn record_overhead(&self, overhead_us: u64) {
        if let Ok(mut guard) = self.overhead_samples.write() {
            if guard.len() >= 256 {
                guard.pop_front();
            }
            guard.push_back(overhead_us);
        }
    }

    pub fn broadcast_snapshot(&self) {
        if self.live_tx.receiver_count() == 0 {
            return;
        }
        if let Ok(json) = serde_json::to_string(&self.snapshot()) {
            let _ = self.live_tx.send(json);
        }
    }

    pub fn snapshot(&self) -> GatewaySnapshot {
        let mut active: Vec<RequestSnapshot> =
            self.active_requests.iter().map(|e| e.value().clone()).collect();
        active.sort_by(|a, b| b.id.cmp(&a.id));

        let recent_requests = self
            .recent_requests
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();

        let recent_events = self
            .recent_events
            .read()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default();

        let tok_s_history: Vec<f64> = self
            .tok_s_history
            .read()
            .map(|q| q.iter().copied().collect())
            .unwrap_or_default();

        let avg_decode_tok_s = if tok_s_history.is_empty() {
            0.0
        } else {
            tok_s_history.iter().sum::<f64>() / tok_s_history.len() as f64
        };

        let (p50_ttft_ms, p99_ttft_ms) = self
            .ttft_samples
            .read()
            .map(|q| {
                let mut v: Vec<u64> = q.iter().copied().collect();
                (percentile_u64(&mut v, 0.50), percentile_u64(&mut v, 0.99))
            })
            .unwrap_or((0, 0));

        let p99_overhead_us = self
            .overhead_samples
            .read()
            .map(|q| {
                let mut v: Vec<u64> = q.iter().copied().collect();
                percentile_u64(&mut v, 0.99)
            })
            .unwrap_or(0);

        let upstreams = self
            .upstreams
            .iter()
            .map(|(name, c)| UpstreamMetricsSnapshot {
                name: name.clone(),
                base_url: c.base_url.clone(),
                max_in_flight: c.max_in_flight,
                in_flight: c.in_flight.load(Ordering::Relaxed),
                queued: c.queued.load(Ordering::Relaxed),
                total_requests: c.total_requests.load(Ordering::Relaxed),
                total_errors: c.total_errors.load(Ordering::Relaxed),
            })
            .collect();

        GatewaySnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            data_bind: self.data_bind.clone(),
            admin_bind: self.admin_bind.clone(),
            default_mode: self.default_mode.clone(),
            rss_mib: process_rss_mib(),
            vram_mib: 0.0,
            total_requests: self.total_requests.load(Ordering::Relaxed),
            total_errors: self.total_errors.load(Ordering::Relaxed),
            total_prompt_tokens: self.total_prompt_tokens.load(Ordering::Relaxed),
            total_completion_tokens: self.total_completion_tokens.load(Ordering::Relaxed),
            total_reasoning_tokens: self.total_reasoning_tokens.load(Ordering::Relaxed),
            total_redacted_entities: self.total_redacted_entities.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            hybrid_diverts: self.hybrid_diverts.load(Ordering::Relaxed),
            policy_blocks: self.policy_blocks.load(Ordering::Relaxed),
            trifecta_blocks: self.trifecta_blocks.load(Ordering::Relaxed),
            avg_decode_tok_s,
            p50_ttft_ms,
            p99_ttft_ms,
            p99_overhead_us,
            tok_s_history,
            upstreams,
            active_requests: active,
            recent_requests,
            recent_events,
        }
    }

    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(2048);
        out.push_str("# HELP aegis_requests_total Total requests handled by aegis-gw\n");
        out.push_str("# TYPE aegis_requests_total counter\n");
        out.push_str(&format!("aegis_requests_total {}\n", s.total_requests));

        out.push_str("# HELP aegis_errors_total Total failed or rejected requests\n");
        out.push_str("# TYPE aegis_errors_total counter\n");
        out.push_str(&format!("aegis_errors_total {}\n", s.total_errors));

        out.push_str("# HELP aegis_tokens_total Total tokens observed by direction\n");
        out.push_str("# TYPE aegis_tokens_total counter\n");
        out.push_str(&format!(
            "aegis_tokens_total{{kind=\"prompt\"}} {}\n",
            s.total_prompt_tokens
        ));
        out.push_str(&format!(
            "aegis_tokens_total{{kind=\"completion\"}} {}\n",
            s.total_completion_tokens
        ));
        out.push_str(&format!(
            "aegis_tokens_total{{kind=\"reasoning\"}} {}\n",
            s.total_reasoning_tokens
        ));

        out.push_str("# HELP aegis_process_rss_mib Resident memory of aegis-gw in MiB\n");
        out.push_str("# TYPE aegis_process_rss_mib gauge\n");
        out.push_str(&format!("aegis_process_rss_mib {:.2}\n", s.rss_mib));

        out.push_str("# HELP aegis_process_vram_mib GPU VRAM used by aegis-gw in MiB\n");
        out.push_str("# TYPE aegis_process_vram_mib gauge\n");
        out.push_str(&format!("aegis_process_vram_mib {:.2}\n", s.vram_mib));

        out.push_str("# HELP aegis_decode_tok_s_avg Rolling average decode tokens per second\n");
        out.push_str("# TYPE aegis_decode_tok_s_avg gauge\n");
        out.push_str(&format!(
            "aegis_decode_tok_s_avg {:.2}\n",
            s.avg_decode_tok_s
        ));

        out.push_str("# HELP aegis_ttft_ms Time to first token quantiles in milliseconds\n");
        out.push_str("# TYPE aegis_ttft_ms gauge\n");
        out.push_str(&format!(
            "aegis_ttft_ms{{quantile=\"0.5\"}} {}\n",
            s.p50_ttft_ms
        ));
        out.push_str(&format!(
            "aegis_ttft_ms{{quantile=\"0.99\"}} {}\n",
            s.p99_ttft_ms
        ));

        out.push_str("# HELP aegis_gateway_overhead_us_p99 Gateway ingress overhead p99 in microseconds\n");
        out.push_str("# TYPE aegis_gateway_overhead_us_p99 gauge\n");
        out.push_str(&format!(
            "aegis_gateway_overhead_us_p99 {}\n",
            s.p99_overhead_us
        ));

        out.push_str("# HELP aegis_span_cache_total BLAKE3 span cache lookups\n");
        out.push_str("# TYPE aegis_span_cache_total counter\n");
        out.push_str(&format!(
            "aegis_span_cache_total{{result=\"hit\"}} {}\n",
            s.cache_hits
        ));
        out.push_str(&format!(
            "aegis_span_cache_total{{result=\"miss\"}} {}\n",
            s.cache_misses
        ));
        out.push_str("# HELP aegis_hybrid_diverts_total Requests diverted from cloud to local sovereign upstream\n");
        out.push_str("# TYPE aegis_hybrid_diverts_total counter\n");
        out.push_str(&format!("aegis_hybrid_diverts_total {}\n", s.hybrid_diverts));

        out.push_str("# HELP aegis_policy_blocks_total Requests or tool calls blocked by aegis-policy\n");
        out.push_str("# TYPE aegis_policy_blocks_total counter\n");
        out.push_str(&format!("aegis_policy_blocks_total {}\n", s.policy_blocks));

        out.push_str("# HELP aegis_trifecta_blocks_total Tool calls blocked by deterministic Lethal Trifecta IFC\n");
        out.push_str("# TYPE aegis_trifecta_blocks_total counter\n");
        out.push_str(&format!("aegis_trifecta_blocks_total {}\n", s.trifecta_blocks));

        out.push_str("# HELP aegis_upstream_inflight Current in-flight requests per upstream\n");
        out.push_str("# TYPE aegis_upstream_inflight gauge\n");
        for up in &s.upstreams {
            out.push_str(&format!(
                "aegis_upstream_inflight{{upstream=\"{}\"}} {}\n",
                up.name, up.in_flight
            ));
            out.push_str(&format!(
                "aegis_upstream_queued{{upstream=\"{}\"}} {}\n",
                up.name, up.queued
            ));
        }

        out
    }
}

fn percentile_u64(values: &mut [u64], q: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let idx = ((values.len() - 1) as f64 * q).round() as usize;
    values[idx.min(values.len() - 1)]
}

pub fn process_rss_mib() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm")
            && let Some(rss_pages_str) = statm.split_whitespace().nth(1)
            && let Ok(rss_pages) = rss_pages_str.parse::<u64>()
        {
            // Standard 4 KiB page size on x86_64 Linux
            return (rss_pages as f64 * 4096.0) / (1024.0 * 1024.0);
        }
        0.0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0.0
    }
}

fn spawn_siem_only_bridge(siem_tx: mpsc::Sender<AuditRecord>) -> mpsc::UnboundedSender<AuditRecord> {
    let (tx, mut rx) = mpsc::unbounded_channel::<AuditRecord>();
    tokio::spawn(async move {
        while let Some(rec) = rx.recv().await {
            let _ = siem_tx.try_send(rec);
        }
    });
    tx
}

fn rotated_audit_path(active: &std::path::Path, last_seq: u64) -> std::path::PathBuf {
    let parent = active
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let stem = active
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("aegis-audit");
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    parent.join(format!("{stem}.{ts}-seq{last_seq}.jsonl"))
}

fn spawn_audit_writer(
    path: String,
    hash_chain: bool,
    max_bytes: u64,
    siem_tx: Option<mpsc::Sender<AuditRecord>>,
) -> mpsc::UnboundedSender<AuditRecord> {
    let (tx, mut rx) = mpsc::unbounded_channel::<AuditRecord>();
    tokio::spawn(async move {
        let active_path = std::path::PathBuf::from(&path);
        let (mut next_seq, mut prev_hash) = if hash_chain {
            resume_chain_state(&active_path)
        } else {
            (1, String::new())
        };

        while let Some(mut record) = rx.recv().await {
            // Check size-based BLAKE3-chained rotation BEFORE sealing the incoming record
            if max_bytes > 0
                && let Ok(meta) = std::fs::metadata(&active_path)
                && meta.len() >= max_bytes
            {
                let rotated = rotated_audit_path(&active_path, next_seq.saturating_sub(1));
                if let Err(err) = std::fs::rename(&active_path, &rotated) {
                    tracing::warn!("failed to rotate audit ledger {path}: {err}");
                } else if hash_chain {
                    let prev_name = rotated
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("previous.jsonl")
                        .to_string();
                    let mut anchor = AuditRecord {
                        seq: 0,
                        prev_hash: None,
                        entry_hash: None,
                        timestamp: Utc::now(),
                        request_id: 0,
                        source_addr: "control-plane".to_string(),
                        user: "aegis-audit-rotator".to_string(),
                        auth_source: "system".to_string(),
                        process_name: None,
                        pid: None,
                        upstream: "control-plane".to_string(),
                        model: prev_name,
                        mode: GatewayMode::Passthrough,
                        priority: Priority::Low,
                        stream: false,
                        status_code: 200,
                        prompt_tokens: 0,
                        completion_tokens: 0,
                        reasoning_tokens: 0,
                        output_tokens: 0,
                        queue_wait_ms: 0,
                        ttft_ms: None,
                        total_ms: 0,
                        decode_tok_s: None,
                        gateway_overhead_us: 0,
                        tier0_us: 0,
                        vault_us: 0,
                        redacted_entities: 0,
                        policy_decision: Some("rotated".to_string()),
                        policy_rule: Some("audit:chain_continuation".to_string()),
                        engagement_id: None,
                        error: None,
                    };
                    if let Ok(anchor_hash) = seal_audit_record(&mut anchor, next_seq, &prev_hash) {
                        prev_hash = anchor_hash;
                        next_seq += 1;
                        if let Ok(mut line) = serde_json::to_string(&anchor)
                            && let Ok(mut file) =
                                OpenOptions::new().create(true).append(true).open(&active_path)
                        {
                            line.push('\n');
                            let _ = file.write_all(line.as_bytes());
                        }
                        if let Some(ref s_tx) = siem_tx {
                            let _ = s_tx.try_send(anchor);
                        }
                    }
                }
            }

            if hash_chain {
                match seal_audit_record(&mut record, next_seq, &prev_hash) {
                    Ok(new_hash) => {
                        prev_hash = new_hash;
                        next_seq += 1;
                    }
                    Err(err) => {
                        tracing::warn!("failed to seal audit record hash-chain: {err}");
                        continue;
                    }
                }
            }
            if let Ok(mut line) = serde_json::to_string(&record) {
                line.push('\n');
                match OpenOptions::new().create(true).append(true).open(&active_path) {
                    Ok(mut file) => {
                        if let Err(err) = file.write_all(line.as_bytes()) {
                            tracing::warn!("failed to write audit log {path}: {err}");
                        }
                    }
                    Err(err) => {
                        tracing::warn!("failed to open audit log {path}: {err}");
                    }
                }
            }
            if let Some(ref s_tx) = siem_tx {
                let _ = s_tx.try_send(record);
            }
        }
    });
    tx
}
