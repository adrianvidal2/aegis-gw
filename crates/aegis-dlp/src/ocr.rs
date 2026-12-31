//! Layer-B pluggable local CPU OCR engines for Vision DLP (`0.0 MiB` GPU VRAM,
//! non-blocking async): [`HttpOcrEngine`] (sidecar HTTP OCR) and [`CommandOcrEngine`]
//! (direct no-shell CLI invocation such as `tesseract`), with hard wall-clock timeouts
//! and bounded concurrency/output.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use aegis_core::{OcrBackendKind, VisionDlpConfig};
use anyhow::{Context, bail};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::Semaphore;

const MAX_OCR_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImageFormat {
    Png,
    Jpeg,
    Webp,
    Gif,
    Svg,
    Unknown,
}

impl ImageFormat {
    pub fn content_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Gif => "image/gif",
            Self::Svg => "image/svg+xml",
            Self::Unknown => "application/octet-stream",
        }
    }
}

/// Pluggable Layer-B local CPU OCR engine trait (0.0 MiB GPU VRAM, non-blocking async).
/// Supports local/sidecar HTTP OCR engines (`HttpOcrEngine`) and direct no-shell CLI binaries
/// (`CommandOcrEngine`, e.g. `tesseract`) with hard concurrency & wall-clock timeouts.
#[async_trait]
pub trait ImageOcrEngine: Send + Sync {
    fn is_active(&self) -> bool {
        false
    }

    async fn extract_text(&self, _format: ImageFormat, _bytes: &[u8]) -> anyhow::Result<String> {
        Ok(String::new())
    }
}

/// Default zero-dependency OCR placeholder used when Layer-A pure-Rust Vision DLP runs standalone.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopOcrEngine;

#[async_trait]
impl ImageOcrEngine for NoopOcrEngine {}

/// Layer-B HTTP sidecar OCR engine (e.g., local PaddleOCR / ONNX OCR / Tesseract HTTP sidecar).
/// Sends raw image bytes via `POST` with strict timeout, concurrency semaphore, and bounded output.
pub struct HttpOcrEngine {
    endpoint: String,
    api_key_env: Option<String>,
    timeout: Duration,
    max_output_chars: usize,
    semaphore: Arc<Semaphore>,
    client: reqwest::Client,
}

impl HttpOcrEngine {
    pub fn new(
        endpoint: String,
        api_key_env: Option<String>,
        timeout: Duration,
        max_output_chars: usize,
        max_concurrent: usize,
    ) -> anyhow::Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .context("failed to build HTTP OCR client")?;
        Ok(Self {
            endpoint,
            api_key_env,
            timeout,
            max_output_chars: max_output_chars.max(256),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            client,
        })
    }
}

#[async_trait]
impl ImageOcrEngine for HttpOcrEngine {
    fn is_active(&self) -> bool {
        true
    }

    async fn extract_text(&self, format: ImageFormat, bytes: &[u8]) -> anyhow::Result<String> {
        let _permit = tokio::time::timeout(self.timeout, self.semaphore.acquire())
            .await
            .context("timed out waiting for HTTP OCR concurrency slot")?
            .context("HTTP OCR semaphore closed")?;

        let mut req = self
            .client
            .post(&self.endpoint)
            .header("Content-Type", format.content_type())
            .body(bytes.to_vec());

        if let Some(ref env_name) = self.api_key_env
            && let Ok(token) = std::env::var(env_name)
            && !token.trim().is_empty()
        {
            req = req.bearer_auth(token.trim());
        }

        let resp = tokio::time::timeout(self.timeout, req.send())
            .await
            .context("HTTP OCR request timed out")?
            .with_context(|| format!("HTTP OCR request to {} failed", self.endpoint))?;

        let status = resp.status();
        let is_json = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json"));

        let raw = tokio::time::timeout(self.timeout, resp.bytes())
            .await
            .context("HTTP OCR response body timed out")?
            .context("failed reading HTTP OCR response body")?;

        if !status.is_success() {
            let preview = String::from_utf8_lossy(&raw[..raw.len().min(200)]);
            bail!("HTTP OCR returned status {status}: {preview}");
        }

        let capped = &raw[..raw.len().min(MAX_OCR_RESPONSE_BYTES)];
        let text_raw = String::from_utf8_lossy(capped);
        let trimmed = text_raw.trim();

        let extracted = if is_json || trimmed.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                val.get("text")
                    .or_else(|| val.get("extracted_text"))
                    .or_else(|| val.get("ocr_text"))
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_default()
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };

        Ok(extracted.chars().take(self.max_output_chars).collect())
    }
}

/// Layer-B local CLI OCR engine (invokes e.g. `tesseract` directly without `/bin/sh`).
/// Enforces hard wall-clock timeout with `kill_on_drop(true)`, bounded stdout, and concurrency cap.
pub struct CommandOcrEngine {
    bin: String,
    args: Vec<String>,
    timeout: Duration,
    max_output_chars: usize,
    semaphore: Arc<Semaphore>,
}

impl CommandOcrEngine {
    pub fn new(
        bin: String,
        args: Vec<String>,
        timeout: Duration,
        max_output_chars: usize,
        max_concurrent: usize,
    ) -> Self {
        Self {
            bin,
            args,
            timeout,
            max_output_chars: max_output_chars.max(256),
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }
}

#[async_trait]
impl ImageOcrEngine for CommandOcrEngine {
    fn is_active(&self) -> bool {
        true
    }

    async fn extract_text(&self, _format: ImageFormat, bytes: &[u8]) -> anyhow::Result<String> {
        let _permit = tokio::time::timeout(self.timeout, self.semaphore.acquire())
            .await
            .context("timed out waiting for Command OCR concurrency slot")?
            .context("Command OCR semaphore closed")?;

        let mut child = Command::new(&self.bin)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("failed to spawn local OCR binary '{}'", self.bin))?;

        let payload = bytes.to_vec();
        let mut stdin = child.stdin.take().context("OCR child stdin unavailable")?;
        let mut stdout = child.stdout.take().context("OCR child stdout unavailable")?;
        let mut stderr = child.stderr.take().context("OCR child stderr unavailable")?;

        let max_bytes = (self.max_output_chars.saturating_mul(4)).min(MAX_OCR_RESPONSE_BYTES);

        let run_future = async move {
            let write_fut = async move {
                let _ = stdin.write_all(&payload).await;
                let _ = stdin.shutdown().await;
            };
            let read_out_fut = async move {
                let mut buf = Vec::new();
                let mut limited = (&mut stdout).take(max_bytes as u64);
                let _ = limited.read_to_end(&mut buf).await;
                buf
            };
            let read_err_fut = async move {
                let mut buf = Vec::new();
                let mut limited = (&mut stderr).take(4096);
                let _ = limited.read_to_end(&mut buf).await;
                buf
            };

            let ((), out_bytes, err_bytes) = tokio::join!(write_fut, read_out_fut, read_err_fut);
            let status = child
                .wait()
                .await
                .context("failed waiting for local OCR binary")?;
            Ok::<_, anyhow::Error>((status, out_bytes, err_bytes))
        };

        let (status, out_bytes, err_bytes) = tokio::time::timeout(self.timeout, run_future)
            .await
            .with_context(|| {
                format!(
                    "local OCR binary '{}' exceeded timeout of {} ms (terminated)",
                    self.bin,
                    self.timeout.as_millis()
                )
            })??;

        if !status.success() {
            let err_str = String::from_utf8_lossy(&err_bytes);
            bail!(
                "local OCR binary '{}' exited with {}: {}",
                self.bin,
                status,
                err_str.trim()
            );
        }

        let text = String::from_utf8_lossy(&out_bytes);
        Ok(text.chars().take(self.max_output_chars).collect())
    }
}

/// Builds the configured Layer-B `ImageOcrEngine` from `[dlp.vision]`.
pub fn build_ocr_engine(cfg: &VisionDlpConfig) -> anyhow::Result<Arc<dyn ImageOcrEngine>> {
    let timeout = Duration::from_millis(cfg.ocr_timeout_ms.clamp(250, 30_000));
    match cfg.ocr_backend {
        OcrBackendKind::None => Ok(Arc::new(NoopOcrEngine)),
        OcrBackendKind::Http => {
            let endpoint = cfg
                .ocr_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| s.starts_with("http://") || s.starts_with("https://"))
                .context("dlp.vision.ocr_backend = 'http' requires a valid http(s):// ocr_endpoint")?;
            Ok(Arc::new(HttpOcrEngine::new(
                endpoint.to_string(),
                cfg.ocr_api_key_env.clone(),
                timeout,
                cfg.ocr_max_output_chars,
                cfg.ocr_max_concurrent,
            )?))
        }
        OcrBackendKind::Command => {
            let bin = cfg.ocr_command_bin.trim();
            if bin.is_empty() {
                bail!("dlp.vision.ocr_backend = 'command' requires a non-empty ocr_command_bin");
            }
            Ok(Arc::new(CommandOcrEngine::new(
                bin.to_string(),
                cfg.ocr_command_args.clone(),
                timeout,
                cfg.ocr_max_output_chars,
                cfg.ocr_max_concurrent,
            )))
        }
    }
}
