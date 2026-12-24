use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use aegis_core::{EntityKind, SemanticDetector, SemanticReport, Span};
use aegis_tier0::Tier0Engine;
use aegis_tier0::evasion::{inspect_evasions, obfuscated_text_has_injection_directive};
use aegis_tier1::merge_tier0_and_tier1_spans;
use anyhow::Result;
use dashmap::DashMap;

/// Zero-PII cached analysis output (only byte offsets, kinds, and calibrated risk scores).
#[derive(Debug, Clone)]
pub struct CachedAnalysis {
    pub spans: Arc<Vec<Span>>,
    pub injection_score: f32,
    pub tool_poisoning_score: f32,
}

/// Zero-PII BLAKE3 span & semantic cache for multi-turn 128K conversations.
/// Keyed by `blake3(model_version_hash || text)` — never stores plaintext PII, and automatically
/// invalidates entries when the Tier-1 ONNX model is upgraded.
pub struct SpanCache {
    entries: DashMap<[u8; 32], CachedAnalysis>,
    max_entries: usize,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl SpanCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: DashMap::with_capacity(max_entries.min(4096)),
            max_entries: max_entries.max(64),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    fn cache_key(model_version_hash: &[u8; 32], text: &str) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(model_version_hash);
        hasher.update(text.as_bytes());
        *hasher.finalize().as_bytes()
    }

    fn pairwise_cache_key(
        model_version_hash: &[u8; 32],
        user_goal: &str,
        untrusted_data: &str,
    ) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(model_version_hash);
        hasher.update(b"pw\0");
        hasher.update(user_goal.as_bytes());
        hasher.update(b"\0");
        hasher.update(untrusted_data.as_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Scans `text` using `tier0` on cache miss, or returns cached spans in ~1 μs on cache hit.
    /// Returns `(spans, was_cache_hit)`.
    pub fn scan_cached(&self, tier0: &Tier0Engine, text: &str) -> (Arc<Vec<Span>>, bool) {
        let key = Self::cache_key(&[0u8; 32], text);
        if let Some(hit) = self.entries.get(&key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return (Arc::clone(&hit.value().spans), true);
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let spans = Arc::new(tier0.scan(text));
        self.insert_bounded(
            key,
            CachedAnalysis {
                spans: Arc::clone(&spans),
                injection_score: 0.0,
                tool_poisoning_score: 0.0,
            },
        );
        (spans, false)
    }

    /// Runs Tier-0 + Tier-1 (when `semantic.is_active()`) with BLAKE3 model-versioned caching.
    /// Guarantees Tier-0 deterministic spans always take precedence over Tier-1 spans.
    /// Returns `(analysis, was_cache_hit, tier0_us, tier1_us)`.
    pub async fn analyze_cached(
        &self,
        tier0: &Tier0Engine,
        semantic: &dyn SemanticDetector,
        text: &str,
        fail_closed_on_error: bool,
    ) -> Result<(CachedAnalysis, bool, u64, u64)> {
        let model_hash = semantic.model_version_hash();
        let key = Self::cache_key(&model_hash, text);
        if let Some(hit) = self.entries.get(&key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok((hit.value().clone(), true, 0, 0));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let t0 = Instant::now();
        let t0_spans = tier0.scan(text);
        let tier0_us = t0.elapsed().as_micros() as u64;

        let mut tier1_us = 0u64;
        let mut final_spans = t0_spans;
        let mut injection_score = 0.0f32;
        let mut tool_poisoning_score = 0.0f32;

        if semantic.is_active() {
            match semantic.analyze(text, &final_spans).await {
                Ok(SemanticReport {
                    spans: t1_spans,
                    injection_score: inj,
                    tool_poisoning_score: pois,
                    inference_us,
                }) => {
                    tier1_us = inference_us;
                    injection_score = inj;
                    tool_poisoning_score = pois;
                    if !t1_spans.is_empty() {
                        final_spans = merge_tier0_and_tier1_spans(text, &final_spans, t1_spans);
                    }
                }
                Err(err) => {
                    if fail_closed_on_error {
                        return Err(err);
                    }
                    tracing::warn!("Tier-1 semantic inference failed (fail-open): {err}");
                }
            }
        }

        // Anti-evasion secondary inspection (homoglyphs / mixed-script / Base64 / URL-encoded payloads)
        let evasion = inspect_evasions(text);
        if evasion.has_secondary_views() {
            // 1. Canonicalized homoglyph / fullwidth view
            if let Some(ref canon) = evasion.canonical_view {
                let canon_t0 = tier0.scan(canon);
                if canon_t0.iter().any(|s| {
                    matches!(
                        s.kind,
                        EntityKind::SecretKey
                            | EntityKind::DniEs
                            | EntityKind::NieEs
                            | EntityKind::Iban
                            | EntityKind::CreditCard
                    )
                }) && final_spans.is_empty()
                {
                    // Fullwidth/homoglyph obfuscated PII or secret detected -> raise risk score
                    injection_score = injection_score.max(0.95);
                }
                if (evasion.mixed_script_tokens > 0 || evasion.homoglyph_count >= 4)
                    && obfuscated_text_has_injection_directive(canon).is_some()
                {
                    injection_score = injection_score.max(0.97);
                }
                if semantic.is_active()
                    && let Ok(rep) = semantic.analyze(canon, &canon_t0).await
                {
                    tier1_us += rep.inference_us;
                    injection_score = injection_score.max(rep.injection_score);
                    tool_poisoning_score = tool_poisoning_score.max(rep.tool_poisoning_score);
                }
            }

            // 2. Decoded Base64 / dense URL-encoded payloads
            for dec in &evasion.decoded_payloads {
                let dec_t0 = tier0.scan(&dec.text);
                if dec_t0.iter().any(|s| s.kind == EntityKind::SecretKey) {
                    injection_score = injection_score.max(0.96);
                }
                if obfuscated_text_has_injection_directive(&dec.text).is_some() {
                    injection_score = injection_score.max(0.98);
                }
                if semantic.is_active()
                    && let Ok(rep) = semantic.analyze(&dec.text, &dec_t0).await
                {
                    tier1_us += rep.inference_us;
                    injection_score = injection_score.max(rep.injection_score);
                    tool_poisoning_score = tool_poisoning_score.max(rep.tool_poisoning_score);
                }
            }
        }

        let analysis = CachedAnalysis {
            spans: Arc::new(final_spans),
            injection_score,
            tool_poisoning_score,
        };
        self.insert_bounded(key, analysis.clone());
        Ok((analysis, false, tier0_us, tier1_us))
    }

    /// Pairwise Task-Drift analysis (`(user_goal, untrusted_data)`) for untrusted tool outputs,
    /// `function_call_output`, `tool_result`, and `functionResponse`.
    /// When the loaded Tier-1 model does not advertise `supports_pairwise()` (e.g. `v5`) or
    /// `user_goal` is empty, delegates transparently to `analyze_cached`.
    pub async fn analyze_pairwise_cached(
        &self,
        tier0: &Tier0Engine,
        semantic: &dyn SemanticDetector,
        user_goal: Option<&str>,
        untrusted_data: &str,
        fail_closed_on_error: bool,
    ) -> Result<(CachedAnalysis, bool, u64, u64)> {
        let Some(goal) = user_goal.map(str::trim).filter(|g| !g.is_empty()) else {
            return self
                .analyze_cached(tier0, semantic, untrusted_data, fail_closed_on_error)
                .await;
        };
        if !semantic.is_active() || !semantic.supports_pairwise() {
            return self
                .analyze_cached(tier0, semantic, untrusted_data, fail_closed_on_error)
                .await;
        }

        let model_hash = semantic.model_version_hash();
        let key = Self::pairwise_cache_key(&model_hash, goal, untrusted_data);
        if let Some(hit) = self.entries.get(&key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok((hit.value().clone(), true, 0, 0));
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let t0 = Instant::now();
        let t0_spans = tier0.scan(untrusted_data);
        let tier0_us = t0.elapsed().as_micros() as u64;

        let mut tier1_us = 0u64;
        let mut final_spans = t0_spans;
        let mut injection_score = 0.0f32;
        let mut tool_poisoning_score = 0.0f32;

        match semantic.analyze_pairwise(goal, untrusted_data, &final_spans).await {
            Ok(SemanticReport {
                spans: t1_spans,
                injection_score: inj,
                tool_poisoning_score: pois,
                inference_us,
            }) => {
                tier1_us = inference_us;
                injection_score = inj;
                tool_poisoning_score = pois;
                if !t1_spans.is_empty() {
                    final_spans =
                        merge_tier0_and_tier1_spans(untrusted_data, &final_spans, t1_spans);
                }
            }
            Err(err) => {
                if fail_closed_on_error {
                    return Err(err);
                }
                tracing::warn!("Tier-1 pairwise semantic inference failed (fail-open): {err}");
            }
        }

        // Preserve anti-evasion secondary views on untrusted tool output
        let evasion = inspect_evasions(untrusted_data);
        if evasion.has_secondary_views() {
            if let Some(ref canon) = evasion.canonical_view {
                let canon_t0 = tier0.scan(canon);
                if (evasion.mixed_script_tokens > 0 || evasion.homoglyph_count >= 4)
                    && obfuscated_text_has_injection_directive(canon).is_some()
                {
                    injection_score = injection_score.max(0.97);
                }
                if let Ok(rep) = semantic.analyze_pairwise(goal, canon, &canon_t0).await {
                    tier1_us += rep.inference_us;
                    injection_score = injection_score.max(rep.injection_score);
                    tool_poisoning_score = tool_poisoning_score.max(rep.tool_poisoning_score);
                }
            }
            for dec in &evasion.decoded_payloads {
                let dec_t0 = tier0.scan(&dec.text);
                if dec_t0.iter().any(|s| s.kind == EntityKind::SecretKey) {
                    injection_score = injection_score.max(0.96);
                }
                if obfuscated_text_has_injection_directive(&dec.text).is_some() {
                    injection_score = injection_score.max(0.98);
                }
                if let Ok(rep) = semantic.analyze_pairwise(goal, &dec.text, &dec_t0).await {
                    tier1_us += rep.inference_us;
                    injection_score = injection_score.max(rep.injection_score);
                    tool_poisoning_score = tool_poisoning_score.max(rep.tool_poisoning_score);
                }
            }
        }

        let analysis = CachedAnalysis {
            spans: Arc::new(final_spans),
            injection_score,
            tool_poisoning_score,
        };
        self.insert_bounded(key, analysis.clone());
        Ok((analysis, false, tier0_us, tier1_us))
    }

    fn insert_bounded(&self, key: [u8; 32], value: CachedAnalysis) {
        if self.entries.len() >= self.max_entries {
            self.entries.clear();
        }
        self.entries.insert(key, value);
    }

    pub fn clear(&self) {
        self.entries.clear();
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::AnonymizerConfig;

    #[test]
    fn blake3_cache_hits_on_repeated_history_messages() {
        let tier0 = Tier0Engine::new(&AnonymizerConfig::default()).unwrap();
        let cache = SpanCache::new(128);
        let msg = "Cliente con DNI 12345678Z y servidor 192.168.1.10";

        let (s1, hit1) = cache.scan_cached(&tier0, msg);
        let (s2, hit2) = cache.scan_cached(&tier0, msg);
        assert!(!hit1);
        assert!(hit2);
        assert_eq!(s1.len(), 2);
        assert_eq!(s1.len(), s2.len());
        assert_eq!(cache.stats(), (1, 1));
    }
}
