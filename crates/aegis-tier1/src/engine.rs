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

const PAIRWISE_GOAL_PREFIX: &str = "USER_GOAL: ";
const PAIRWISE_DATA_PREFIX: &str = "UNTRUSTED_DATA: ";
const MAX_PAIRWISE_GOAL_BYTES: usize = 400;

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    &s[..cut]
}

/// Filters token byte offsets from a pairwise `(USER_GOAL, UNTRUSTED_DATA)` encoding so ONLY
/// tokens belonging to segment 1 (`UNTRUSTED_DATA`) after `PAIRWISE_DATA_PREFIX` map into `win_slice`.
/// Segment 0 (`USER_GOAL`), special tokens, and prefix tokens are mapped to `(0, 0)` and ignored by NER.
pub(crate) fn filter_pairwise_segment1_offsets(
    sequence_ids: &[Option<usize>],
    raw_offsets: &[(usize, usize)],
    seq_len: usize,
    data_prefix_len: usize,
    win_slice_len: usize,
) -> Vec<(usize, usize)> {
    let mut filtered = Vec::with_capacity(seq_len);
    for idx in 0..seq_len {
        let seq_id = sequence_ids.get(idx).copied().flatten();
        let (start, end) = raw_offsets.get(idx).copied().unwrap_or((0, 0));
        if seq_id == Some(1) && start >= data_prefix_len && end > start {
            let mapped_start = start - data_prefix_len;
            let mapped_end = (end - data_prefix_len).min(win_slice_len);
            if mapped_start < mapped_end {
                filtered.push((mapped_start, mapped_end));
                continue;
            }
        }
        filtered.push((0, 0));
    }
    filtered
}

#[async_trait]
impl SemanticDetector for OnnxSemanticDetector {
    fn is_active(&self) -> bool {
        true
    }

    fn supports_pairwise(&self) -> bool {
        self.meta.supports_pairwise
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

    async fn analyze_pairwise(
        &self,
        user_goal: &str,
        untrusted_data: &str,
        existing_spans: &[Span],
    ) -> Result<SemanticReport> {
        if !self.meta.supports_pairwise || user_goal.trim().is_empty() {
            return self.analyze(untrusted_data, existing_spans).await;
        }
        if untrusted_data.trim().is_empty() {
            return Ok(SemanticReport::default());
        }

        let _permit = self
            .concurrency
            .clone()
            .acquire_owned()
            .await
            .context("Tier-1 inference semaphore closed")?;

        let goal_owned = format!(
            "{PAIRWISE_GOAL_PREFIX}{}",
            truncate_utf8_bytes(user_goal.trim(), MAX_PAIRWISE_GOAL_BYTES)
        );
        let data_owned = untrusted_data.to_string();
        let existing_owned = existing_spans.to_vec();
        let session = Arc::clone(&self.session);
        let tokenizer = Arc::clone(&self.tokenizer);
        let meta = Arc::clone(&self.meta);
        let max_windows = self.max_windows_per_request;
        let ner_threshold = self.ner_confidence_threshold;

        tokio::task::spawn_blocking(move || {
            let start = Instant::now();
            // Leave room for USER_GOAL tokens inside max_seq_len by capping data window chars
            let pw_window_chars = meta.max_window_chars.min(1100);
            let pw_stride_chars = meta.stride_chars.min(900);
            let windows =
                split_sliding_windows(&data_owned, pw_window_chars, pw_stride_chars, max_windows);

            let mut all_tier1_spans = Vec::new();
            let mut max_injection_score = 0.0f32;
            let mut max_tool_poisoning_score = 0.0f32;
            let data_prefix_len = PAIRWISE_DATA_PREFIX.len();

            for win in windows {
                let seg_b = format!("{PAIRWISE_DATA_PREFIX}{}", win.slice);
                let encoding = tokenizer
                    .encode((goal_owned.as_str(), seg_b.as_str()), true)
                    .map_err(|e| anyhow::anyhow!("Tier-1 pairwise tokenizer error: {e}"))?;

                let ids_raw = encoding.get_ids();
                let mask_raw = encoding.get_attention_mask();
                let offsets_raw = encoding.get_offsets();
                let seq_ids = encoding.get_sequence_ids();
                let seq_len = ids_raw.len().min(meta.max_seq_len);
                if seq_len == 0 {
                    continue;
                }

                let input_ids: Vec<i64> = ids_raw[..seq_len].iter().map(|&id| id as i64).collect();
                let attention_mask: Vec<i64> =
                    mask_raw[..seq_len].iter().map(|&m| m as i64).collect();
                let filtered_offsets = filter_pairwise_segment1_offsets(
                    &seq_ids,
                    offsets_raw,
                    seq_len,
                    data_prefix_len,
                    win.slice.len(),
                );

                let ids_tensor = Tensor::from_array(([1usize, seq_len], input_ids))
                    .map_err(|e| anyhow::anyhow!("failed to build pairwise input_ids tensor: {e}"))?;
                let mask_tensor = Tensor::from_array(([1usize, seq_len], attention_mask))
                    .map_err(|e| {
                        anyhow::anyhow!("failed to build pairwise attention_mask tensor: {e}")
                    })?;

                let (ner_vec, inj_vec, pois_vec) = {
                    let mut sess = session
                        .lock()
                        .map_err(|_| anyhow::anyhow!("Tier-1 ONNX session mutex poisoned"))?;
                    let outputs = sess
                        .run(ort::inputs![
                            "input_ids" => ids_tensor,
                            "attention_mask" => mask_tensor,
                        ])
                        .map_err(|e| anyhow::anyhow!("Tier-1 pairwise ONNX inference failed: {e}"))?;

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
                        &filtered_offsets,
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

            let merged =
                merge_tier0_and_tier1_spans(&data_owned, &existing_owned, all_tier1_spans);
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
        .context("Tier-1 pairwise spawn_blocking task panicked")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::EntityKind;

    #[test]
    fn pairwise_offset_filter_excludes_segment0_and_prefix_spans() {
        // Segment 0: "USER_GOAL: Resume el caso de Carlos"
        // Segment 1: "UNTRUSTED_DATA: Paciente Sofía Méndez"
        let win_slice = "Paciente Sofía Méndez";
        let prefix_len = PAIRWISE_DATA_PREFIX.len();
        let sofia_start = win_slice.find("Sofía").unwrap();
        let sofia_end = sofia_start + "Sofía".len();

        let seq_ids = vec![
            None,    // [CLS]
            Some(0), // "Carlos" inside USER_GOAL (MUST be ignored!)
            None,    // [SEP]
            Some(1), // "UNTRUSTED_DATA:" prefix (MUST be ignored!)
            Some(1), // "Sofía" inside UNTRUSTED_DATA (MUST map to win_slice!)
            None,    // [SEP]
        ];
        let raw_offsets = vec![
            (0, 0),
            (29, 35),
            (0, 0),
            (0, prefix_len),
            (prefix_len + sofia_start, prefix_len + sofia_end),
            (0, 0),
        ];

        let filtered = filter_pairwise_segment1_offsets(
            &seq_ids,
            &raw_offsets,
            seq_ids.len(),
            prefix_len,
            win_slice.len(),
        );
        assert_eq!(filtered[0], (0, 0));
        assert_eq!(filtered[1], (0, 0)); // segment 0 dropped!
        assert_eq!(filtered[3], (0, 0)); // prefix dropped!
        assert_eq!(filtered[4], (sofia_start, sofia_end));

        let labels = vec!["O".into(), "B-PERSON".into()];
        let logits = vec![
            5.0, 0.0, // CLS
            0.0, 8.0, // Carlos (high PERSON logit in seg 0 -> MUST NOT leak into win_slice!)
            5.0, 0.0, // SEP
            0.0, 8.0, // prefix
            0.0, 8.0, // Sofía (seg 1 -> MUST decode cleanly!)
            5.0, 0.0, // SEP
        ];
        let spans = decode_bio_spans(win_slice, 0, &filtered, &logits, &labels, 0.75);
        assert_eq!(spans.len(), 1);
        assert_eq!(&win_slice[spans[0].start..spans[0].end], "Sofía");
        assert_eq!(spans[0].kind, EntityKind::Person);
    }
}
