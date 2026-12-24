use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Companion metadata exported alongside `aegis-encoder-v1` ONNX weights.
/// Controls calibrated temperature scaling, window limits, and BIO label mapping.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelMetadata {
    #[serde(default = "default_model_version")]
    pub model_version: String,
    #[serde(default = "default_max_seq_len")]
    pub max_seq_len: usize,
    #[serde(default = "default_window_chars")]
    pub max_window_chars: usize,
    #[serde(default = "default_stride_chars")]
    pub stride_chars: usize,
    #[serde(default = "default_temp")]
    pub injection_temperature: f32,
    #[serde(default = "default_temp")]
    pub tool_poisoning_temperature: f32,
    /// Set to `true` by `aegis-encoder-v6+` bundles trained on pairwise `(USER_GOAL, UNTRUSTED_DATA)`.
    /// Defaults to `false` so existing `v5` bundles remain 100% backward compatible.
    #[serde(default)]
    pub supports_pairwise: bool,
    #[serde(default = "default_ner_labels")]
    pub ner_labels: Vec<String>,
}

fn default_model_version() -> String {
    "aegis-encoder-v1".to_string()
}

fn default_max_seq_len() -> usize {
    512
}

fn default_window_chars() -> usize {
    1500
}

fn default_stride_chars() -> usize {
    1250
}

fn default_temp() -> f32 {
    1.0
}

fn default_ner_labels() -> Vec<String> {
    vec![
        "O".to_string(),
        "B-PERSON".to_string(),
        "I-PERSON".to_string(),
        "B-ORG".to_string(),
        "I-ORG".to_string(),
        "B-LOC".to_string(),
        "I-LOC".to_string(),
        "B-HEALTH".to_string(),
        "I-HEALTH".to_string(),
        "B-CUSTOM".to_string(),
        "I-CUSTOM".to_string(),
    ]
}

impl Default for ModelMetadata {
    fn default() -> Self {
        Self {
            model_version: default_model_version(),
            max_seq_len: default_max_seq_len(),
            max_window_chars: default_window_chars(),
            stride_chars: default_stride_chars(),
            injection_temperature: default_temp(),
            tool_poisoning_temperature: default_temp(),
            supports_pairwise: false,
            ner_labels: default_ner_labels(),
        }
    }
}

impl ModelMetadata {
    pub fn load_or_default(path: Option<&Path>) -> Result<Self> {
        let Some(p) = path else {
            return Ok(Self::default());
        };
        if !p.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(p)
            .with_context(|| format!("failed to read semantic model metadata {}", p.display()))?;
        let meta: Self = serde_json::from_str(&raw)
            .with_context(|| format!("invalid JSON in semantic metadata {}", p.display()))?;
        Ok(meta)
    }
}
