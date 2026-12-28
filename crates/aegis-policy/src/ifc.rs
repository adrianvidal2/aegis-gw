use std::collections::VecDeque;
use std::time::{Duration, Instant};

use aegis_core::{ConfidentialityLevel, EntityKind, MultiTurnConfig, confidentiality_for_entity};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

const MAX_TAINT_SOURCES: usize = 16;
const MAX_SEEN_TURN_HASHES: usize = 32;

#[derive(Debug, Clone)]
struct SessionTaintState {
    max_confidentiality: ConfidentialityLevel,
    tainted_by_untrusted: bool,
    taint_sources: Vec<String>,
    max_injection_score: f32,
    max_tool_poisoning_score: f32,
    cumulative_risk: f32,
    turn_count: u32,
    recent_turn_fragments: VecDeque<String>,
    seen_turn_hashes: VecDeque<[u8; 32]>,
    last_access: Instant,
}

impl Drop for SessionTaintState {
    fn drop(&mut self) {
        for frag in &mut self.recent_turn_fragments {
            frag.zeroize();
        }
    }
}

impl Default for SessionTaintState {
    fn default() -> Self {
        Self {
            max_confidentiality: ConfidentialityLevel::Public,
            tainted_by_untrusted: false,
            taint_sources: Vec::new(),
            max_injection_score: 0.0,
            max_tool_poisoning_score: 0.0,
            cumulative_risk: 0.0,
            turn_count: 0,
            recent_turn_fragments: VecDeque::new(),
            seen_turn_hashes: VecDeque::new(),
            last_access: Instant::now(),
        }
    }
}

/// Result of recording a turn into a session's multi-turn sliding window & Crescendo leaky bucket.
#[derive(Debug, Clone, Default)]
pub struct TurnRiskUpdate {
    pub is_new_turn: bool,
    pub cumulative_risk: f32,
    pub turn_count: u32,
    /// Space-joined sliding window of the last `window_turns` fragments (only when >= 2 turns).
    pub joined_window: Option<String>,
    /// Compact-joined sliding window (catches Base64/tokens split verbatim across turns).
    pub joined_compact: Option<String>,
}

/// Immutable telemetry/decision snapshot of a session's IFC security lattice state.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SessionTaintSnapshot {
    pub max_confidentiality: ConfidentialityLevel,
    pub tainted_by_untrusted: bool,
    pub taint_sources: Vec<String>,
    pub max_injection_score: f32,
    pub max_tool_poisoning_score: f32,
    #[serde(default)]
    pub cumulative_risk: f32,
    #[serde(default)]
    pub turn_count: u32,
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
    #[serde(default)]
    pub cumulative_risk: f32,
    #[serde(default)]
    pub turn_count: u32,
    pub lethal_trifecta_armed: bool,
}

/// Bounded in-RAM session tracker implementing FIDES/CaMeL-inspired Information Flow Control
/// plus multi-turn Crescendo risk accumulation & Split-Payload windowing.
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

    /// Deduplicates a turn against previously observed messages in `session_id` (critical for
    /// stateless full-history APIs like OpenAI `/v1/chat/completions`), updates the Crescendo
    /// leaky-bucket risk accumulator, and returns the joined multi-turn fragment window.
    pub fn record_turn_and_risk(
        &self,
        session_id: &str,
        role: &str,
        text: &str,
        risk_score: f32,
        mt_cfg: &MultiTurnConfig,
    ) -> TurnRiskUpdate {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            let snap = self.snapshot(session_id);
            return TurnRiskUpdate {
                is_new_turn: false,
                cumulative_risk: snap.cumulative_risk,
                turn_count: snap.turn_count,
                joined_window: None,
                joined_compact: None,
            };
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(role.as_bytes());
        hasher.update(b"\0");
        hasher.update(trimmed.as_bytes());
        let turn_hash: [u8; 32] = *hasher.finalize().as_bytes();

        self.enforce_capacity();
        let mut entry = self.sessions.entry(session_id.to_string()).or_default();
        entry.last_access = Instant::now();

        if entry.seen_turn_hashes.iter().any(|h| h == &turn_hash) {
            return TurnRiskUpdate {
                is_new_turn: false,
                cumulative_risk: entry.cumulative_risk,
                turn_count: entry.turn_count,
                joined_window: None,
                joined_compact: None,
            };
        }

        if entry.seen_turn_hashes.len() >= MAX_SEEN_TURN_HASHES {
            entry.seen_turn_hashes.pop_front();
        }
        entry.seen_turn_hashes.push_back(turn_hash);
        entry.turn_count = entry.turn_count.saturating_add(1);

        let window_cap = mt_cfg.window_turns.clamp(2, 16);
        let max_chars = mt_cfg.max_chars_per_turn.clamp(64, 2048);
        let frag: String = trimmed.chars().take(max_chars).collect();

        if entry.recent_turn_fragments.len() >= window_cap
            && let Some(mut evicted) = entry.recent_turn_fragments.pop_front()
        {
            evicted.zeroize();
        }
        entry.recent_turn_fragments.push_back(frag);

        // Leaky-bucket Crescendo accumulator:
        // Turns with risk_score <= risk_floor contribute 0.0 -> 100 benign turns keep cumulative_risk == 0.0.
        let floor = mt_cfg.risk_floor.clamp(0.0, 0.95);
        let decay = mt_cfg.risk_decay.clamp(0.0, 0.99);
        let excess = (risk_score - floor).max(0.0);
        entry.cumulative_risk = (entry.cumulative_risk * decay) + excess;
        if entry.cumulative_risk < 1e-4 {
            entry.cumulative_risk = 0.0;
        }

        let (joined_window, joined_compact) = if entry.recent_turn_fragments.len() >= 2 {
            let parts: Vec<&str> = entry
                .recent_turn_fragments
                .iter()
                .map(String::as_str)
                .collect();
            (Some(parts.join(" ")), Some(parts.join("")))
        } else {
            (None, None)
        };

        TurnRiskUpdate {
            is_new_turn: true,
            cumulative_risk: entry.cumulative_risk,
            turn_count: entry.turn_count,
            joined_window,
            joined_compact,
        }
    }

    /// Returns the space-joined multi-turn fragment window for `session_id` when >= 2 turns exist.
    pub fn joined_window(&self, session_id: &str) -> Option<String> {
        let entry = self.sessions.get(session_id)?;
        if entry.recent_turn_fragments.len() < 2 {
            return None;
        }
        let parts: Vec<&str> = entry
            .recent_turn_fragments
            .iter()
            .map(String::as_str)
            .collect();
        Some(parts.join(" "))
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
            cumulative_risk: entry.cumulative_risk,
            turn_count: entry.turn_count,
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
                    cumulative_risk: v.cumulative_risk,
                    turn_count: v.turn_count,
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
