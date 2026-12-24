use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use aegis_core::OutputGuardConfig;
use aegis_tier0::Tier0Engine;
use aegis_vault::StreamRehydrator;
use bytes::Bytes;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::output_guard::apply_output_guard;

/// Optional streaming Output Guardrails context (anti Markdown Image Exfil + Novel Secret Scrubbing).
pub struct SseOutputGuard {
    pub cfg: OutputGuardConfig,
    pub tier0: Arc<Tier0Engine>,
    pub known_secrets: HashSet<String>,
    pub session_tainted: bool,
    pending_md: String,
    pub findings_count: usize,
}

impl SseOutputGuard {
    pub fn new(
        cfg: OutputGuardConfig,
        tier0: Arc<Tier0Engine>,
        known_secrets: HashSet<String>,
        session_tainted: bool,
    ) -> Self {
        Self {
            cfg,
            tier0,
            known_secrets,
            session_tainted,
            pending_md: String::new(),
            findings_count: 0,
        }
    }

    /// Buffers potential `![alt](url)` Markdown image syntax across SSE chunks so split URLs
    /// are caught and neutralized cleanly without corrupting normal text.
    pub fn filter_delta(&mut self, piece: &str) -> String {
        if !self.cfg.enabled || piece.is_empty() {
            return piece.to_string();
        }
        self.pending_md.push_str(piece);

        // Hold back tail if an unclosed `![...` or trailing `!` could be a split Markdown image
        if let Some(bang_idx) = self.pending_md.rfind("![") {
            let tail = &self.pending_md[bang_idx..];
            if !tail.contains(')') && !tail.contains('\n') && tail.len() < 1024 {
                let safe_prefix = self.pending_md[..bang_idx].to_string();
                self.pending_md.drain(..bang_idx);
                return self.scrub_ready(&safe_prefix);
            }
        } else if self.pending_md.ends_with('!') && self.pending_md.len() < 1024 {
            let split = self.pending_md.len() - 1;
            let safe_prefix = self.pending_md[..split].to_string();
            self.pending_md.drain(..split);
            return self.scrub_ready(&safe_prefix);
        }

        let ready = std::mem::take(&mut self.pending_md);
        self.scrub_ready(&ready)
    }

    pub fn flush(&mut self) -> String {
        if self.pending_md.is_empty() {
            return String::new();
        }
        let ready = std::mem::take(&mut self.pending_md);
        self.scrub_ready(&ready)
    }

    fn scrub_ready(&mut self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let outcome = apply_output_guard(
            text,
            &self.cfg,
            &self.tier0,
            &self.known_secrets,
            self.session_tainted,
        );
        self.findings_count += outcome.findings.len();
        outcome.text
    }
}

/// Stateful SSE line transformer that re-hydrates anonymized placeholders across streaming chunks
/// in `delta.content`, `delta.reasoning_content`, and `delta.tool_calls[i].function.arguments`.
pub struct SseRehydratorPipe {
    line_buf: Vec<u8>,
    entries: Vec<(String, Zeroizing<String>)>,
    content_reh: StreamRehydrator,
    reasoning_reh: StreamRehydrator,
    tool_rehs: HashMap<usize, StreamRehydrator>,
    output_guard: Option<SseOutputGuard>,
    last_id: String,
    last_model: String,
    capture_trace: bool,
    pub raw_output_capture: String,
    pub rehydrated_output_capture: String,
}

const MAX_CAPTURE_BYTES: usize = 32 * 1024;
/// Hard ceiling on a single unterminated SSE line (1 MiB) to prevent OOM DoS from hostile upstreams.
pub const MAX_SSE_LINE_BYTES: usize = 1024 * 1024;

impl SseRehydratorPipe {
    pub fn new(entries: Vec<(String, Zeroizing<String>)>, capture_trace: bool) -> Self {
        let content_reh = StreamRehydrator::new(entries.clone());
        let reasoning_reh = StreamRehydrator::new(entries.clone());
        Self {
            line_buf: Vec::with_capacity(512),
            entries,
            content_reh,
            reasoning_reh,
            tool_rehs: HashMap::new(),
            output_guard: None,
            last_id: "chatcmpl-aegis".to_string(),
            last_model: String::new(),
            capture_trace,
            raw_output_capture: String::new(),
            rehydrated_output_capture: String::new(),
        }
    }

    pub fn with_output_guard(mut self, guard: SseOutputGuard) -> Self {
        self.output_guard = Some(guard);
        self
    }

    pub fn is_noop(&self) -> bool {
        self.entries.is_empty() && !self.capture_trace && self.output_guard.is_none()
    }

    /// Processes an incoming SSE byte chunk and returns transformed SSE bytes ready to forward.
    pub fn process_chunk(&mut self, chunk: &[u8]) -> Bytes {
        let mut out = Vec::with_capacity(chunk.len() + 64);
        for &b in chunk {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                self.transform_line(&line, &mut out);
            } else if b != b'\r' {
                self.line_buf.push(b);
                if self.line_buf.len() >= MAX_SSE_LINE_BYTES {
                    // Fail-safe DoS guard: flush oversized unterminated line verbatim and reset buffer
                    let oversized = std::mem::take(&mut self.line_buf);
                    out.extend_from_slice(&oversized);
                }
            }
        }
        Bytes::from(out)
    }

    /// Current buffered bytes waiting for newline (used by stress/fuzz tests).
    pub fn buffered_len(&self) -> usize {
        self.line_buf.len()
    }

    /// Flushes any trailing line or held placeholder suffix at EOF.
    pub fn finish(&mut self) -> Bytes {
        let mut out = Vec::new();
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            self.transform_line(&line, &mut out);
        }
        self.emit_flush_delta(&mut out);
        Bytes::from(out)
    }

    fn transform_line(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if line.is_empty() {
            out.push(b'\n');
            return;
        }
        let Ok(s) = std::str::from_utf8(line) else {
            out.extend_from_slice(line);
            out.push(b'\n');
            return;
        };
        let trimmed = s.trim();
        let Some(payload) = trimmed.strip_prefix("data:") else {
            out.extend_from_slice(line);
            out.push(b'\n');
            return;
        };
        let data = payload.trim();
        if data == "[DONE]" {
            // Flush any buffered partial tokens BEFORE sending [DONE]
            self.emit_flush_delta(out);
            out.extend_from_slice(b"data: [DONE]\n");
            return;
        }

        let Ok(mut val) = serde_json::from_str::<Value>(data) else {
            out.extend_from_slice(line);
            out.push(b'\n');
            return;
        };

        if let Some(id) = val.get("id").and_then(Value::as_str) {
            self.last_id = id.to_string();
        }
        if let Some(m) = val.get("model").and_then(Value::as_str) {
            self.last_model = m.to_string();
        }

        let mut modified = false;
        let mut has_finish_reason = false;

        if let Some(choice) = val
            .get_mut("choices")
            .and_then(Value::as_array_mut)
            .and_then(|a| a.first_mut())
        {
            if choice
                .get("finish_reason")
                .is_some_and(|v| !v.is_null())
            {
                has_finish_reason = true;
            }

            if let Some(delta) = choice.get_mut("delta").and_then(Value::as_object_mut) {
                if let Some(content) = delta
                    .get("content")
                    .and_then(Value::as_str)
                    .map(ToString::to_string)
                {
                    self.capture_raw(&content);
                    let mut restored = if !self.entries.is_empty() {
                        self.content_reh.push(&content)
                    } else {
                        content.clone()
                    };
                    if let Some(ref mut og) = self.output_guard {
                        restored = og.filter_delta(&restored);
                    }
                    self.capture_rehydrated(&restored);
                    if restored != content {
                        delta.insert("content".to_string(), Value::String(restored));
                        modified = true;
                    }
                }

                for key in ["reasoning_content", "reasoning"] {
                    if let Some(rc) = delta
                        .get(key)
                        .and_then(Value::as_str)
                        .map(ToString::to_string)
                    {
                        if !self.entries.is_empty() {
                            let restored = self.reasoning_reh.push(&rc);
                            if restored != rc {
                                delta.insert(key.to_string(), Value::String(restored));
                                modified = true;
                            }
                        }
                    }
                }

                if !self.entries.is_empty()
                    && let Some(tcs) = delta.get_mut("tool_calls").and_then(Value::as_array_mut)
                {
                    for (i, tc) in tcs.iter_mut().enumerate() {
                        let idx = tc
                            .get("index")
                            .and_then(Value::as_u64)
                            .map(|v| v as usize)
                            .unwrap_or(i);
                        if let Some(func) = tc.get_mut("function").and_then(Value::as_object_mut)
                            && let Some(args) = func
                                .get("arguments")
                                .and_then(Value::as_str)
                                .map(ToString::to_string)
                        {
                            let reh = self
                                .tool_rehs
                                .entry(idx)
                                .or_insert_with(|| StreamRehydrator::new(self.entries.clone()));
                            let restored = reh.push(&args);
                            if restored != args {
                                func.insert("arguments".to_string(), Value::String(restored));
                                modified = true;
                            }
                        }
                    }
                }
            }
        }

        if has_finish_reason {
            // Flush pending rehydrated tokens right before the finish_reason chunk
            self.emit_flush_delta(out);
        }

        if modified {
            if let Ok(serialized) = serde_json::to_string(&val) {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(serialized.as_bytes());
                out.push(b'\n');
                return;
            }
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }

    fn emit_flush_delta(&mut self, out: &mut Vec<u8>) {
        if self.entries.is_empty() && self.output_guard.is_none() {
            return;
        }
        let mut rem_content = if !self.entries.is_empty() {
            self.content_reh.flush()
        } else {
            String::new()
        };
        if let Some(ref mut og) = self.output_guard {
            let mut combined = og.filter_delta(&rem_content);
            combined.push_str(&og.flush());
            rem_content = combined;
        }
        let rem_reasoning = if !self.entries.is_empty() {
            self.reasoning_reh.flush()
        } else {
            String::new()
        };
        if !rem_content.is_empty() {
            self.capture_rehydrated(&rem_content);
        }

        let mut delta = serde_json::Map::new();
        if !rem_content.is_empty() {
            delta.insert("content".to_string(), Value::String(rem_content));
        }
        if !rem_reasoning.is_empty() {
            delta.insert("reasoning_content".to_string(), Value::String(rem_reasoning));
        }

        let mut flushed_tools = Vec::new();
        for (idx, reh) in &mut self.tool_rehs {
            let rem = reh.flush();
            if !rem.is_empty() {
                flushed_tools.push(json!({
                    "index": idx,
                    "function": { "arguments": rem }
                }));
            }
        }
        if !flushed_tools.is_empty() {
            delta.insert("tool_calls".to_string(), Value::Array(flushed_tools));
        }

        if !delta.is_empty() {
            let chunk = json!({
                "id": self.last_id,
                "object": "chat.completion.chunk",
                "model": self.last_model,
                "choices": [{
                    "index": 0,
                    "delta": Value::Object(delta),
                    "finish_reason": Value::Null
                }]
            });
            if let Ok(s) = serde_json::to_string(&chunk) {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(s.as_bytes());
                out.extend_from_slice(b"\n\n");
            }
        }
    }

    fn capture_raw(&mut self, s: &str) {
        if self.capture_trace && self.raw_output_capture.len() < MAX_CAPTURE_BYTES {
            self.raw_output_capture.push_str(s);
        }
    }

    fn capture_rehydrated(&mut self, s: &str) {
        if self.capture_trace && self.rehydrated_output_capture.len() < MAX_CAPTURE_BYTES {
            self.rehydrated_output_capture.push_str(s);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rehydrates_split_sse_chunks_without_corrupting_stream() {
        let entries = vec![
            ("<DNI_1>".to_string(), Zeroizing::new("12345678Z".to_string())),
            (
                "198.51.100.1".to_string(),
                Zeroizing::new("192.168.10.42".to_string()),
            ),
        ];
        let mut pipe = SseRehydratorPipe::new(entries, true);

        let c1 = pipe.process_chunk(
            b"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"DNI <DN\"}}]}\n\n",
        );
        let c2 = pipe.process_chunk(
            b"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"I_1> en 198.51.\"}}]}\n\n",
        );
        let c3 = pipe.process_chunk(
            b"data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"100.1!\"}}]}\n\n",
        );
        let c4 = pipe.process_chunk(b"data: [DONE]\n\n");
        let c5 = pipe.finish();

        let combined = format!(
            "{}{}{}{}{}",
            String::from_utf8_lossy(&c1),
            String::from_utf8_lossy(&c2),
            String::from_utf8_lossy(&c3),
            String::from_utf8_lossy(&c4),
            String::from_utf8_lossy(&c5),
        );

        assert!(combined.contains("12345678Z"));
        assert!(combined.contains("192.168.10.42"));
        assert!(!combined.contains("<DNI_1>"));
        assert!(combined.contains("data: [DONE]"));
        assert_eq!(pipe.raw_output_capture, "DNI <DNI_1> en 198.51.100.1!");
        assert_eq!(
            pipe.rehydrated_output_capture,
            "DNI 12345678Z en 192.168.10.42!"
        );
    }
}
