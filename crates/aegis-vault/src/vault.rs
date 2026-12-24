use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use aegis_core::{AnonymizerConfig, EntityKind, Span};
use anyhow::{Result, anyhow};
use chacha20poly1305::aead::{Aead, KeyInit, OsRng, rand_core::RngCore};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionRecord {
    pub kind: EntityKind,
    pub placeholder: String,
    pub source: String,
    pub original_len: usize,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct EncryptedEntry {
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

struct SessionVault {
    session_key: Zeroizing<[u8; 32]>,
    hash_to_token: HashMap<[u8; 32], String>,
    token_to_cipher: HashMap<String, EncryptedEntry>,
    counters: BTreeMap<EntityKind, u32>,
    last_access: Instant,
}

impl SessionVault {
    fn new(master_key: &[u8; 32], session_id: &str) -> Self {
        let mut key_material = Zeroizing::new(Vec::with_capacity(32 + session_id.len()));
        key_material.extend_from_slice(master_key);
        key_material.extend_from_slice(session_id.as_bytes());
        let derived = blake3::derive_key("aegis-gw-session-vault-v1", &key_material);

        Self {
            session_key: Zeroizing::new(derived),
            hash_to_token: HashMap::new(),
            token_to_cipher: HashMap::new(),
            counters: BTreeMap::new(),
            last_access: Instant::now(),
        }
    }

    fn key_hash(&self, plaintext: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.session_key, plaintext.as_bytes()).as_bytes()
    }

    fn encrypt(&self, plaintext: &str) -> Result<EncryptedEntry> {
        let cipher = XChaCha20Poly1305::new((&*self.session_key).into());
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|_| anyhow!("vault AEAD encryption failed"))?;
        Ok(EncryptedEntry {
            nonce: nonce_bytes,
            ciphertext,
        })
    }

    fn decrypt(&self, entry: &EncryptedEntry) -> Result<Zeroizing<String>> {
        let cipher = XChaCha20Poly1305::new((&*self.session_key).into());
        let nonce = XNonce::from_slice(&entry.nonce);
        let mut raw = cipher
            .decrypt(nonce, entry.ciphertext.as_ref())
            .map_err(|_| anyhow!("vault AEAD decryption failed"))?;
        let text = String::from_utf8(raw.clone()).map_err(|e| {
            raw.zeroize();
            anyhow!("vault decrypted invalid UTF-8: {e}")
        })?;
        raw.zeroize();
        Ok(Zeroizing::new(text))
    }

    fn get_or_insert(
        &mut self,
        kind: EntityKind,
        original: &str,
        fpp_ips: bool,
        fpp_emails: bool,
    ) -> Result<String> {
        self.last_access = Instant::now();
        let h = self.key_hash(original);
        if let Some(existing) = self.hash_to_token.get(&h) {
            return Ok(existing.clone());
        }

        let counter = self.counters.entry(kind).or_insert(0);
        *counter += 1;
        let idx = *counter;

        let token = generate_placeholder(kind, idx, original, fpp_ips, fpp_emails);
        let encrypted = self.encrypt(original)?;
        self.hash_to_token.insert(h, token.clone());
        self.token_to_cipher.insert(token.clone(), encrypted);
        Ok(token)
    }

    fn decrypted_pairs(&mut self) -> Result<Vec<(String, Zeroizing<String>)>> {
        self.last_access = Instant::now();
        let mut out = Vec::with_capacity(self.token_to_cipher.len());
        for (tok, enc) in &self.token_to_cipher {
            out.push((tok.clone(), self.decrypt(enc)?));
        }
        Ok(out)
    }
}

/// Ephemeral in-RAM encrypted vault keyed by session ID.
/// Never writes plaintext PII to disk; entries are encrypted with XChaCha20-Poly1305 and zeroized on drop/TTL.
pub struct VaultStore {
    master_key: Zeroizing<[u8; 32]>,
    sessions: DashMap<String, SessionVault>,
    ttl: Duration,
    format_preserving_ips: bool,
    format_preserving_emails: bool,
}

impl VaultStore {
    pub fn new(cfg: &AnonymizerConfig) -> Self {
        Self::new_with_shared_key(cfg, None)
    }

    /// Creates a `VaultStore` using either a random ephemeral master key (single-node default)
    /// or a deterministic BLAKE3-derived cluster key (for multi-replica HA with client-side encryption).
    pub fn new_with_shared_key(cfg: &AnonymizerConfig, shared_secret: Option<&str>) -> Self {
        let master = if let Some(secret) = shared_secret.filter(|s| !s.is_empty()) {
            blake3::derive_key("aegis-gw-ha-vault-master-v1", secret.as_bytes())
        } else {
            let mut rnd = [0u8; 32];
            OsRng.fill_bytes(&mut rnd);
            rnd
        };
        Self {
            master_key: Zeroizing::new(master),
            sessions: DashMap::new(),
            ttl: Duration::from_secs(cfg.vault_ttl_secs.max(60)),
            format_preserving_ips: cfg.format_preserving_ips,
            format_preserving_emails: cfg.format_preserving_emails,
        }
    }

    pub fn has_session(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    /// Exports a session's placeholder mapping as an authenticated `XChaCha20-Poly1305` ciphertext
    /// blob (`[nonce(24) || ciphertext]`) safe for untrusted Redis/Valkey HA storage.
    pub fn export_session_ciphertext(&self, session_id: &str) -> Result<Option<Vec<u8>>> {
        let Some(mut session) = self.sessions.get_mut(session_id) else {
            return Ok(None);
        };
        let pairs_zero = session.decrypted_pairs()?;
        let pairs: Vec<(String, String)> = pairs_zero
            .into_iter()
            .map(|(k, v)| (k, (*v).clone()))
            .collect();
        let payload = serde_json::json!({
            "counters": session.counters,
            "pairs": pairs,
        });
        let raw = Zeroizing::new(serde_json::to_vec(&payload)?);

        let cipher = XChaCha20Poly1305::new((&*session.session_key).into());
        let mut nonce_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = XNonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, raw.as_slice())
            .map_err(|_| anyhow!("HA vault blob encryption failed"))?;

        let mut blob = Vec::with_capacity(24 + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(Some(blob))
    }

    /// Authenticates and decrypts an `XChaCha20-Poly1305` HA blob from Redis/Valkey,
    /// merging all placeholders into local RAM while immediately zeroizing plaintext buffers.
    pub fn import_session_ciphertext(&self, session_id: &str, blob: &[u8]) -> Result<usize> {
        if blob.len() <= 24 {
            return Err(anyhow!("HA vault blob too short"));
        }
        let mut session = self
            .sessions
            .entry(session_id.to_string())
            .or_insert_with(|| SessionVault::new(&self.master_key, session_id));

        let cipher = XChaCha20Poly1305::new((&*session.session_key).into());
        let nonce = XNonce::from_slice(&blob[..24]);
        let raw = Zeroizing::new(
            cipher
                .decrypt(nonce, &blob[24..])
                .map_err(|_| anyhow!("HA vault blob authentication/decryption failed"))?,
        );

        #[derive(Deserialize)]
        struct SessionBlob {
            counters: BTreeMap<EntityKind, u32>,
            pairs: Vec<(String, String)>,
        }
        let parsed: SessionBlob = serde_json::from_slice(&raw)?;
        for (kind, count) in parsed.counters {
            let entry = session.counters.entry(kind).or_insert(0);
            if count > *entry {
                *entry = count;
            }
        }
        let mut imported = 0usize;
        for (token, original) in parsed.pairs {
            let h = session.key_hash(&original);
            if !session.token_to_cipher.contains_key(&token) {
                let enc = session.encrypt(&original)?;
                session.hash_to_token.insert(h, token.clone());
                session.token_to_cipher.insert(token, enc);
                imported += 1;
            }
        }
        session.last_access = Instant::now();
        Ok(imported)
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Replaces `spans` in `text` with deterministic session-scoped placeholders, storing
    /// encrypted originals in RAM.
    pub fn anonymize_text(
        &self,
        session_id: &str,
        text: &str,
        spans: &[Span],
    ) -> Result<(String, Vec<RedactionRecord>)> {
        if spans.is_empty() {
            return Ok((text.to_string(), Vec::new()));
        }

        let mut session = self
            .sessions
            .entry(session_id.to_string())
            .or_insert_with(|| SessionVault::new(&self.master_key, session_id));

        let mut out = String::with_capacity(text.len());
        let mut records = Vec::with_capacity(spans.len());
        let mut cursor = 0usize;

        for span in spans {
            if span.start < cursor || span.end > text.len() || !text.is_char_boundary(span.start) || !text.is_char_boundary(span.end) {
                continue;
            }
            out.push_str(&text[cursor..span.start]);
            let original = &text[span.start..span.end];
            let placeholder = session.get_or_insert(
                span.kind,
                original,
                self.format_preserving_ips,
                self.format_preserving_emails,
            )?;
            out.push_str(&placeholder);
            records.push(RedactionRecord {
                kind: span.kind,
                placeholder,
                source: span.source.clone(),
                original_len: original.len(),
            });
            cursor = span.end;
        }
        out.push_str(&text[cursor..]);
        Ok((out, records))
    }

    /// Returns a short-lived decrypted mapping snapshot for building a `StreamRehydrator`
    /// on an authorized downstream response. Automatically zeroized on drop.
    pub fn session_rehydration_pairs(
        &self,
        session_id: &str,
    ) -> Result<Vec<(String, Zeroizing<String>)>> {
        let Some(mut session) = self.sessions.get_mut(session_id) else {
            return Ok(Vec::new());
        };
        session.decrypted_pairs()
    }

    /// Convenience non-streaming re-hydration using the streaming automaton in one shot.
    pub fn rehydrate_text(&self, session_id: &str, text: &str) -> Result<String> {
        let pairs = self.session_rehydration_pairs(session_id)?;
        if pairs.is_empty() {
            return Ok(text.to_string());
        }
        let mut rehydrator = crate::StreamRehydrator::new(pairs);
        let mut out = rehydrator.push(text);
        out.push_str(&rehydrator.flush());
        Ok(out)
    }

    /// Evicts expired sessions, zeroizing all encrypted buffers and derived keys in RAM.
    pub fn evict_expired(&self) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|_, v| v.last_access.elapsed() <= self.ttl);
        before.saturating_sub(self.sessions.len())
    }
}

fn generate_placeholder(
    kind: EntityKind,
    idx: u32,
    original: &str,
    fpp_ips: bool,
    fpp_emails: bool,
) -> String {
    match kind {
        EntityKind::PrivateIp if fpp_ips => {
            // RFC 5737 TEST-NET-2 synthetic IPv4, preserving optional /CIDR
            let last_octet = ((idx - 1) % 253) + 1;
            let third_octet = 100 + ((idx - 1) / 253) % 100;
            if let Some((_, cidr)) = original.split_once('/') {
                format!("198.51.{third_octet}.{last_octet}/{cidr}")
            } else {
                format!("198.51.{third_octet}.{last_octet}")
            }
        }
        EntityKind::Email if fpp_emails => format!("user_{idx}@anon.invalid"),
        EntityKind::DniEs => format!("<DNI_{idx}>"),
        EntityKind::NieEs => format!("<NIE_{idx}>"),
        EntityKind::CifEs => format!("<CIF_{idx}>"),
        EntityKind::NussEs => format!("<NUSS_{idx}>"),
        EntityKind::Iban => format!("<IBAN_{idx}>"),
        EntityKind::CreditCard => format!("<CARD_{idx}>"),
        EntityKind::Email => format!("<EMAIL_{idx}>"),
        EntityKind::Phone => format!("<PHONE_{idx}>"),
        EntityKind::PrivateIp => format!("<IP_{idx}>"),
        EntityKind::SecretKey => format!("<SECRET_{idx}>"),
        EntityKind::Person => format!("<PERSON_{idx}>"),
        EntityKind::Organization => format!("<ORG_{idx}>"),
        EntityKind::Location => format!("<LOC_{idx}>"),
        EntityKind::HealthData => format!("<HEALTH_{idx}>"),
        EntityKind::Custom => format!("<TERM_{idx}>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_anonymize_and_rehydrate_is_consistent_per_session() {
        let cfg = AnonymizerConfig::default();
        let vault = VaultStore::new(&cfg);

        let text = "DNI 12345678Z de ana@empresa.es en 192.168.1.50 (repite 12345678Z)";
        let spans = vec![
            Span { start: 4, end: 13, kind: EntityKind::DniEs, confidence: 1.0, source: "test".into() },
            Span { start: 17, end: 31, kind: EntityKind::Email, confidence: 1.0, source: "test".into() },
            Span { start: 35, end: 47, kind: EntityKind::PrivateIp, confidence: 1.0, source: "test".into() },
            Span { start: 56, end: 65, kind: EntityKind::DniEs, confidence: 1.0, source: "test".into() },
        ];

        let (anon, recs) = vault.anonymize_text("sess-1", text, &spans).unwrap();
        assert_eq!(recs.len(), 4);
        assert_eq!(
            anon,
            "DNI <DNI_1> de user_1@anon.invalid en 198.51.100.1 (repite <DNI_1>)"
        );

        let restored = vault.rehydrate_text("sess-1", &anon).unwrap();
        assert_eq!(restored, text);
    }
}
