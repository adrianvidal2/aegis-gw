use anyhow::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    DniEs,
    NieEs,
    CifEs,
    NussEs,
    Iban,
    CreditCard,
    Email,
    Phone,
    PrivateIp,
    SecretKey,
    Person,
    Organization,
    Location,
    HealthData,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: EntityKind,
    pub confidence: f32,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SemanticReport {
    pub spans: Vec<Span>,
    pub injection_score: f32,
    pub tool_poisoning_score: f32,
    pub inference_us: u64,
}

/// Extension boundary for Tier-1 local neural semantic detection (NER + XPIA + Tool Poisoning).
#[async_trait]
pub trait SemanticDetector: Send + Sync {
    async fn analyze(&self, text: &str, existing_spans: &[Span]) -> Result<SemanticReport>;

    /// Pairwise Task-Drift analysis (`[CLS] USER_GOAL: ... [SEP] UNTRUSTED_DATA: ... [SEP]`).
    /// Used when inspecting untrusted tool outputs, RAG chunks, or MCP results in the context of
    /// the human's actual goal. Default implementation falls back cleanly to single-text `analyze`.
    async fn analyze_pairwise(
        &self,
        _user_goal: &str,
        untrusted_data: &str,
        existing_spans: &[Span],
    ) -> Result<SemanticReport> {
        self.analyze(untrusted_data, existing_spans).await
    }

    /// Returns true if a real semantic model is loaded and active (false for no-op).
    fn is_active(&self) -> bool {
        false
    }

    /// Returns true if the loaded Tier-1 model supports native pairwise `(user_goal, untrusted_data)`.
    fn supports_pairwise(&self) -> bool {
        false
    }

    /// Stable BLAKE3 fingerprint of model weights/metadata used to version the zero-PII span cache.
    fn model_version_hash(&self) -> [u8; 32] {
        [0u8; 32]
    }
}

#[derive(Debug, Default)]
pub struct NoopSemanticDetector;

#[async_trait]
impl SemanticDetector for NoopSemanticDetector {
    async fn analyze(&self, _text: &str, _existing_spans: &[Span]) -> Result<SemanticReport> {
        Ok(SemanticReport::default())
    }
}
