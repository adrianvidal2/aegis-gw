use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

static ORT_ENV: OnceLock<Environment> = OnceLock::new();

use aegis_core::{SemanticConfig, SemanticDetector, SemanticReport, Span};
use anyhow::{Context, Result};
use async_trait::async_trait;
use ort::environment::Environment;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
use ort::value::Tensor;
use tokenizers::Tokenizer;
use tokio::sync::Semaphore;

use crate::fusion::{decode_bio_spans, merge_tier0_and_tier1_spans, softmax_binary_positive};
use crate::meta::ModelMetadata;
use crate::window::split_sliding_windows;

/// Local ONNX Runtime (`ort`) multi-task semantic detector implementing the `aegis-encoder-v1` ABI.
///
/// Runs strictly on CPU (0 MiB GPU VRAM by default) with bounded `intra_op_threads` and bounded
/// concurrency semaphore inside `spawn_blocking` so it coexists cleanly with Basalt on Blackwell `sm_120`.
///
/// Expected ONNX ABI (`aegis-encoder-v1`):
/// - Inputs: `input_ids` (`i64[1, seq_len]`), `attention_mask` (`i64[1, seq_len]`)
/// - Outputs:
///   - `ner_logits` (`f32[1, seq_len, num_labels]`)
///   - `injection_logits` (`f32[1, 2]`)
///   - `tool_poisoning_logits` (`f32[1, 2]`)
pub struct OnnxSemanticDetector {
    session: Arc<Mutex<Session>>,
    tokenizer: Arc<Tokenizer>,
    meta: Arc<ModelMetadata>,
    concurrency: Arc<Semaphore>,
    max_windows_per_request: usize,
    ner_confidence_threshold: f32,
    version_hash: [u8; 32],
}

impl OnnxSemanticDetector {
    pub fn from_config(cfg: &SemanticConfig) -> Result<Self> {
        let model_path = Path::new(&cfg.model_path);
        let tokenizer_path = Path::new(&cfg.tokenizer_path);
        let meta_path = cfg.meta_path.as_deref().map(Path::new);

        let meta = ModelMetadata::load_or_default(meta_path)?;
        let tokenizer = Tokenizer::from_file(tokenizer_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to load Tier-1 tokenizer '{}': {e}",
                tokenizer_path.display()
            )
        })?;

        let env = match ORT_ENV.get() {
            Some(existing) => existing,
            None => {
                let built = ort::init()
                    .with_name("aegis-tier1")
                    .build()
                    .map_err(|e| anyhow::anyhow!("failed to initialize ORT environment: {e}"))?;
                let _ = ORT_ENV.set(built);
                ORT_ENV.get().expect("ORT_ENV initialized")
            }
        };

        let threads = cfg.intra_op_threads.clamp(1, 8);
        let session = Session::builder(env)
            .map_err(|e| anyhow::anyhow!("failed to create ORT session builder: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| anyhow::anyhow!("failed to set ORT optimization level: {e}"))?
            .with_intra_threads(threads)
            .map_err(|e| anyhow::anyhow!("failed to set ORT intra_op_threads: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| anyhow::anyhow!("failed to set ORT inter_op_threads: {e}"))?
            .commit_from_file(model_path)
            .map_err(|e| {
                anyhow::anyhow!(
                    "failed to load Tier-1 ONNX model '{}': {e}",
                    model_path.display()
                )
            })?;

        // Fingerprint model metadata + first 64 KiB of weights for cache invalidation on model upgrade
        let mut hasher = blake3::Hasher::new();
        hasher.update(meta.model_version.as_bytes());
        hasher.update(cfg.model_path.as_bytes());
        if let Ok(bytes) = std::fs::read(model_path) {
            let prefix = bytes.len().min(65_536);
            hasher.update(&bytes[..prefix]);
            hasher.update(&(bytes.len() as u64).to_le_bytes());
        }
        let version_hash = *hasher.finalize().as_bytes();

        Ok(Self {
            session: Arc::new(Mutex::new(session)),
            tokenizer: Arc::new(tokenizer),
            meta: Arc::new(meta),
            concurrency: Arc::new(Semaphore::new(cfg.max_concurrent_inferences.max(1))),
            max_windows_per_request: cfg.max_windows_per_request.max(1),
            ner_confidence_threshold: cfg.ner_confidence_threshold,
            version_hash,
        })
    }
}

#[async_trait]
impl SemanticDetector for OnnxSemanticDetector {
    fn is_active(&self) -> bool {
        true
    }

    fn model_version_hash(&self) -> [u8; 32] {
        self.version_hash
    }

    async fn analyze(&self, text: &str, existing_spans: &[Span]) -> Result<SemanticReport> {
        if text.trim().is_empty() {
            return Ok(SemanticReport::default());
        }

        let _permit = self
            .concurrency
            .clone()
            .acquire_owned()
            .await
            .context("Tier-1 inference semaphore closed")?;

        let text_owned = text.to_string();
        let existing_owned = existing_spans.to_vec();
        let session = Arc::clone(&self.session);
        let tokenizer = Arc::clone(&self.tokenizer);
        let meta = Arc::clone(&self.meta);
        let max_windows = self.max_windows_per_request;
        let ner_threshold = self.ner_confidence_threshold;

        tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            let windows = split_sliding_windows(
                &text_owned,
                meta.max_window_chars,
                meta.stride_chars,
                max_windows,
            );

            let mut all_tier1_spans = Vec::new();
            let mut max_injection_score = 0.0f32;
            let mut max_tool_poisoning_score = 0.0f32;

            for win in windows {
                let encoding = tokenizer
                    .encode(win.slice, true)
                    .map_err(|e| anyhow::anyhow!("Tier-1 tokenizer error: {e}"))?;

                let ids_raw = encoding.get_ids();
                let mask_raw = encoding.get_attention_mask();
                let offsets_raw = encoding.get_offsets();
                let seq_len = ids_raw.len().min(meta.max_seq_len);
                if seq_len == 0 {
                    continue;
                }

                let input_ids: Vec<i64> = ids_raw[..seq_len].iter().map(|&id| id as i64).collect();
                let attention_mask: Vec<i64> =
                    mask_raw[..seq_len].iter().map(|&m| m as i64).collect();
                let offsets: Vec<(usize, usize)> = offsets_raw[..seq_len].to_vec();

                let ids_tensor = Tensor::from_array(([1usize, seq_len], input_ids))
                    .map_err(|e| anyhow::anyhow!("failed to build input_ids tensor: {e}"))?;
                let mask_tensor = Tensor::from_array(([1usize, seq_len], attention_mask))
                    .map_err(|e| anyhow::anyhow!("failed to build attention_mask tensor: {e}"))?;

                let (ner_vec, inj_vec, pois_vec) = {
                    let mut sess = session
                        .lock()
                        .map_err(|_| anyhow::anyhow!("Tier-1 ONNX session mutex poisoned"))?;
                    let outputs = sess
                        .run(ort::inputs![
                            "input_ids" => ids_tensor,
                            "attention_mask" => mask_tensor,
                        ])
                        .map_err(|e| anyhow::anyhow!("Tier-1 ONNX inference failed: {e}"))?;

                    let ner_slice = outputs
                        .get("ner_logits")
                        .and_then(|v| v.try_extract_tensor::<f32>().ok())
                        .map(|(_, data)| data.to_vec())
                        .unwrap_or_default();
                    let inj_slice = outputs
                        .get("injection_logits")
                        .and_then(|v| v.try_extract_tensor::<f32>().ok())
                        .map(|(_, data)| data.to_vec())
                        .unwrap_or_default();
                    let pois_slice = outputs
                        .get("tool_poisoning_logits")
                        .and_then(|v| v.try_extract_tensor::<f32>().ok())
                        .map(|(_, data)| data.to_vec())
                        .unwrap_or_default();
                    (ner_slice, inj_slice, pois_slice)
                };

                if !ner_vec.is_empty() {
                    let win_spans = decode_bio_spans(
                        win.slice,
                        win.byte_offset,
                        &offsets,
                        &ner_vec,
                        &meta.ner_labels,
                        ner_threshold,
                    );
                    all_tier1_spans.extend(win_spans);
                }

                let inj_p = softmax_binary_positive(&inj_vec, meta.injection_temperature);
                if inj_p > max_injection_score {
                    max_injection_score = inj_p;
                }

                let pois_p = softmax_binary_positive(&pois_vec, meta.tool_poisoning_temperature);
                if pois_p > max_tool_poisoning_score {
                    max_tool_poisoning_score = pois_p;
                }
            }

            let merged = merge_tier0_and_tier1_spans(&text_owned, &existing_owned, all_tier1_spans);
            // Return only newly added Tier-1 spans (existing_spans already known to caller)
            let new_spans: Vec<Span> = merged
                .into_iter()
                .filter(|s| s.source.starts_with("tier1:"))
                .collect();

            Ok(SemanticReport {
                spans: new_spans,
                injection_score: max_injection_score,
                tool_poisoning_score: max_tool_poisoning_score,
                inference_us: start.elapsed().as_micros() as u64,
            })
        })
        .await
        .context("Tier-1 spawn_blocking task panicked")?
    }
}
