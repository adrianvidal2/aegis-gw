use serde_json::Value;

/// Incremental SSE inspector for OpenAI / Basalt `/v1/chat/completions` streaming chunks.
/// Tracks reasoning tokens (`reasoning_content` or `<think>...</think>`) vs visible output tokens
/// and extracts exact usage figures without modifying the forwarded payload.
#[derive(Debug, Default)]
pub struct SseStreamInspector {
    line_buf: Vec<u8>,
    in_think_tag: bool,
    tag_tail: String,
    pub saw_first_token: bool,
    pub chunk_reasoning_tokens: u64,
    pub chunk_output_tokens: u64,
    pub usage_prompt_tokens: Option<u64>,
    pub usage_completion_tokens: Option<u64>,
    pub usage_reasoning_tokens: Option<u64>,
    pub saw_done: bool,
}

const MAX_INSPECTOR_LINE_BYTES: usize = 1024 * 1024;

impl SseStreamInspector {
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                self.process_line(&line);
            } else if b != b'\r' {
                if self.line_buf.len() < MAX_INSPECTOR_LINE_BYTES {
                    self.line_buf.push(b);
                } else {
                    // Drop oversized unterminated line to guarantee bounded RAM
                    self.line_buf.clear();
                }
            }
        }
    }

    pub fn finish(&mut self) {
        if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            self.process_line(&line);
        }
    }

    pub fn effective_counts(&self) -> (u64, u64, u64, u64) {
        let prompt = self.usage_prompt_tokens.unwrap_or(0);
        let estimated_total = self.chunk_reasoning_tokens + self.chunk_output_tokens;
        let completion = self.usage_completion_tokens.unwrap_or(estimated_total);

        let reasoning = if let Some(r) = self.usage_reasoning_tokens {
            r
        } else if completion > 0 && estimated_total > 0 {
            let ratio = self.chunk_reasoning_tokens as f64 / estimated_total as f64;
            (completion as f64 * ratio).round() as u64
        } else {
            self.chunk_reasoning_tokens
        };
        let output = completion.saturating_sub(reasoning);
        (prompt, completion, reasoning, output)
    }

    fn process_line(&mut self, line: &[u8]) {
        let Ok(s) = std::str::from_utf8(line) else {
            return;
        };
        let trimmed = s.trim();
        let Some(payload) = trimmed.strip_prefix("data:") else {
            return;
        };
        let data = payload.trim();
        if data.is_empty() {
            return;
        }
        if data == "[DONE]" {
            self.saw_done = true;
            return;
        }
        let Ok(val) = serde_json::from_str::<Value>(data) else {
            return;
        };

        if let Some(usage) = val.get("usage").and_then(Value::as_object) {
            if let Some(pt) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage_prompt_tokens = Some(pt);
            }
            if let Some(ct) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.usage_completion_tokens = Some(ct);
            }
            if let Some(rt) = usage
                .get("completion_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
                .and_then(Value::as_u64)
            {
                self.usage_reasoning_tokens = Some(rt);
            }
        }

        if let Some(delta) = val
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("delta"))
            .and_then(Value::as_object)
        {
            if let Some(rc) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
                && !rc.is_empty()
            {
                self.saw_first_token = true;
                self.chunk_reasoning_tokens += 1;
            }

            if let Some(content) = delta.get("content").and_then(Value::as_str)
                && !content.is_empty()
            {
                self.saw_first_token = true;
                self.classify_content_delta(content);
            }

            if let Some(tc) = delta.get("tool_calls").and_then(Value::as_array)
                && !tc.is_empty()
            {
                self.saw_first_token = true;
                self.chunk_output_tokens += 1;
            }
        }
    }

    fn classify_content_delta(&mut self, delta: &str) {
        self.tag_tail.push_str(delta);

        if !self.in_think_tag && self.tag_tail.contains("<think>") {
            self.in_think_tag = true;
            if let Some(idx) = self.tag_tail.find("<think>") {
                self.tag_tail.drain(..idx + "<think>".len());
            }
        }

        if self.in_think_tag && self.tag_tail.contains("</think>") {
            self.in_think_tag = false;
            if let Some(idx) = self.tag_tail.find("</think>") {
                self.tag_tail.drain(..idx + "</think>".len());
            }
            self.chunk_reasoning_tokens += 1;
        } else if self.in_think_tag {
            self.chunk_reasoning_tokens += 1;
        } else {
            self.chunk_output_tokens += 1;
        }

        // Keep only a small suffix to detect tags split across chunks
        if self.tag_tail.len() > 16 {
            let mut cut = self.tag_tail.len() - 16;
            while cut < self.tag_tail.len() && !self.tag_tail.is_char_boundary(cut) {
                cut += 1;
            }
            self.tag_tail.drain(..cut);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_reasoning_content_and_usage() {
        let mut insp = SseStreamInspector::default();
        insp.feed(
            b"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"step 1\"}}]}\n\n\
              data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"step 2\"}}]}\n\n\
              data: {\"choices\":[{\"delta\":{\"content\":\"42\"}}]}\n\n\
              data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30,\"completion_tokens_details\":{\"reasoning_tokens\":20}}}\n\n\
              data: [DONE]\n\n",
        );
        assert!(insp.saw_first_token);
        assert!(insp.saw_done);
        assert_eq!(insp.effective_counts(), (100, 30, 20, 10));
    }

    #[test]
    fn tracks_split_think_tags_in_content() {
        let mut insp = SseStreamInspector::default();
        insp.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"<thi\"}}]}\n\n");
        insp.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"nk>idea\"}}]}\n\n");
        insp.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"</think>\"}}]}\n\n");
        insp.feed(b"data: {\"choices\":[{\"delta\":{\"content\":\"respuesta\"}}]}\n\n");
        assert!(insp.chunk_reasoning_tokens >= 2);
        assert!(insp.chunk_output_tokens >= 1);
    }
}
