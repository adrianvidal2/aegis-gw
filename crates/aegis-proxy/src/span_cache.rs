use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_core::Span;
use aegis_tier0::Tier0Engine;
use dashmap::DashMap;

/// Zero-PII BLAKE3 span cache for multi-turn 128K conversations.
/// Stores ONLY `(byte_start, byte_end, EntityKind)` spans keyed by BLAKE3 hash of message content —
/// never stores plaintext PII. Skips redundant Tier 0 scans on unchanged conversation history.
pub struct SpanCache {
    entries: DashMap<[u8; 32], Arc<Vec<Span>>>,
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

    /// Scans `text` using `tier0` on cache miss, or returns cached spans in ~1 μs on cache hit.
    /// Returns `(spans, was_cache_hit)`.
    pub fn scan_cached(&self, tier0: &Tier0Engine, text: &str) -> (Arc<Vec<Span>>, bool) {
        let key = *blake3::hash(text.as_bytes()).as_bytes();
        if let Some(hit) = self.entries.get(&key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return (Arc::clone(hit.value()), true);
        }

        self.misses.fetch_add(1, Ordering::Relaxed);
        let spans = Arc::new(tier0.scan(text));
        if self.entries.len() >= self.max_entries {
            // Simple bounded eviction to keep RAM flat (< 2 MiB)
            self.entries.clear();
        }
        self.entries.insert(key, Arc::clone(&spans));
        (spans, false)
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
