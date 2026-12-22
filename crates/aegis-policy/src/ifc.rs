use std::time::{Duration, Instant};

use aegis_core::{ConfidentialityLevel, EntityKind, confidentiality_for_entity};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

const MAX_TAINT_SOURCES: usize = 16;

#[derive(Debug, Clone)]
struct SessionTaintState {
    max_confidentiality: ConfidentialityLevel,
    tainted_by_untrusted: bool,
    taint_sources: Vec<String>,
    max_injection_score: f32,
    max_tool_poisoning_score: f32,
    last_access: Instant,
}

impl Default for SessionTaintState {
    fn default() -> Self {
        Self {
            max_confidentiality: ConfidentialityLevel::Public,
            tainted_by_untrusted: false,
            taint_sources: Vec::new(),
            max_injection_score: 0.0,
            max_tool_poisoning_score: 0.0,
            last_access: Instant::now(),
        }
    }
}

/// Immutable telemetry/decision snapshot of a session's IFC security lattice state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SessionTaintSnapshot {
    pub max_confidentiality: ConfidentialityLevel,
    pub tainted_by_untrusted: bool,
    pub taint_sources: Vec<String>,
    pub max_injection_score: f32,
    pub max_tool_poisoning_score: f32,
}

/// Summary row for Control Plane listing of active IFC-tracked sessions.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SessionTaintEntry {
    pub session_id: String,
    pub max_confidentiality: ConfidentialityLevel,
    pub tainted_by_untrusted: bool,
    pub taint_sources: Vec<String>,
    pub max_injection_score: f32,
    pub max_tool_poisoning_score: f32,
    pub lethal_trifecta_armed: bool,
}

/// Bounded in-RAM session tracker implementing FIDES/CaMeL-inspired Information Flow Control.
pub struct SessionTaintTracker {
    sessions: DashMap<String, SessionTaintState>,
    ttl: Duration,
    max_sessions: usize,
}

impl SessionTaintTracker {
    pub fn new(ttl_secs: u64, max_sessions: usize) -> Self {
        Self {
            sessions: DashMap::with_capacity(max_sessions.min(1024)),
            ttl: Duration::from_secs(ttl_secs.max(60)),
            max_sessions: max_sessions.max(64),
        }
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    fn enforce_capacity(&self) {
        if self.sessions.len() >= self.max_sessions {
            let evicted = self.evict_expired();
            if evicted == 0 && self.sessions.len() >= self.max_sessions {
                // Bounded safety fallback: evict oldest 25% if under heavy unique-session churn
                let mut keys: Vec<(String, Instant)> = self
                    .sessions
                    .iter()
                    .map(|e| (e.key().clone(), e.value().last_access))
                    .collect();
                keys.sort_by_key(|(_, ts)| *ts);
                let to_remove = (self.max_sessions / 4).max(1);
                for (k, _) in keys.into_iter().take(to_remove) {
                    self.sessions.remove(&k);
                }
            }
        }
    }

    /// Monotonically elevates confidentiality level for `session_id`.
    pub fn record_confidentiality(&self, session_id: &str, level: ConfidentialityLevel) {
        self.enforce_capacity();
        let mut entry = self.sessions.entry(session_id.to_string()).or_default();
        entry.last_access = Instant::now();
        if level > entry.max_confidentiality {
            entry.max_confidentiality = level;
        }
    }

    /// Elevates session confidentiality based on detected PII/secret entity kinds.
    pub fn record_entities(&self, session_id: &str, kinds: &[EntityKind]) {
        let Some(max_level) = kinds.iter().copied().map(confidentiality_for_entity).max() else {
            return;
        };
        self.record_confidentiality(session_id, max_level);
    }

    /// Marks `session_id` as tainted by an untrusted external source (e.g., `role: "tool"`, web/email MCP).
    pub fn record_untrusted_source(&self, session_id: &str, source: &str) {
        self.enforce_capacity();
        let mut entry = self.sessions.entry(session_id.to_string()).or_default();
        entry.last_access = Instant::now();
        entry.tainted_by_untrusted = true;
        if !entry.taint_sources.iter().any(|s| s == source) {
            if entry.taint_sources.len() >= MAX_TAINT_SOURCES {
                entry.taint_sources.remove(0);
            }
            entry.taint_sources.push(source.to_string());
        }
    }

    /// Records peak semantic risk scores from Tier-1 for the session.
    pub fn record_semantic_scores(
        &self,
        session_id: &str,
        injection_score: f32,
        tool_poisoning_score: f32,
    ) {
        if injection_score <= 0.0 && tool_poisoning_score <= 0.0 {
            return;
        }
        self.enforce_capacity();
        let mut entry = self.sessions.entry(session_id.to_string()).or_default();
        entry.last_access = Instant::now();
        if injection_score > entry.max_injection_score {
            entry.max_injection_score = injection_score;
        }
        if tool_poisoning_score > entry.max_tool_poisoning_score {
            entry.max_tool_poisoning_score = tool_poisoning_score;
        }
    }

    pub fn snapshot(&self, session_id: &str) -> SessionTaintSnapshot {
        let Some(mut entry) = self.sessions.get_mut(session_id) else {
            return SessionTaintSnapshot::default();
        };
        entry.last_access = Instant::now();
        SessionTaintSnapshot {
            max_confidentiality: entry.max_confidentiality,
            tainted_by_untrusted: entry.tainted_by_untrusted,
            taint_sources: entry.taint_sources.clone(),
            max_injection_score: entry.max_injection_score,
            max_tool_poisoning_score: entry.max_tool_poisoning_score,
        }
    }

    pub fn list_sessions(&self, limit: usize) -> Vec<SessionTaintEntry> {
        let mut out: Vec<SessionTaintEntry> = self
            .sessions
            .iter()
            .filter(|e| e.value().last_access.elapsed() <= self.ttl)
            .map(|e| {
                let v = e.value();
                let armed = v.tainted_by_untrusted
                    && v.max_confidentiality >= ConfidentialityLevel::Confidential;
                SessionTaintEntry {
                    session_id: e.key().clone(),
                    max_confidentiality: v.max_confidentiality,
                    tainted_by_untrusted: v.tainted_by_untrusted,
                    taint_sources: v.taint_sources.clone(),
                    max_injection_score: v.max_injection_score,
                    max_tool_poisoning_score: v.max_tool_poisoning_score,
                    lethal_trifecta_armed: armed,
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.lethal_trifecta_armed
                .cmp(&a.lethal_trifecta_armed)
                .then(b.max_confidentiality.cmp(&a.max_confidentiality))
                .then(b.tainted_by_untrusted.cmp(&a.tainted_by_untrusted))
                .then(a.session_id.cmp(&b.session_id))
        });
        out.truncate(limit);
        out
    }

    pub fn evict_expired(&self) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, v| v.last_access.elapsed() <= self.ttl);
        before.saturating_sub(self.sessions.len())
    }
}
