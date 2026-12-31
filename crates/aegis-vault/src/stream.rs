use zeroize::Zeroizing;

/// Low-latency streaming re-hydration automaton for SSE token streams.
///
/// Emits normal text immediately (0 ms buffering) and holds only the minimal trailing suffix
/// that matches a valid prefix of an active session placeholder (even when split 1 byte at a time
/// across SSE chunks or when one placeholder is a prefix of another, e.g. `198.51.100.1` vs `198.51.100.10`).
pub struct StreamRehydrator {
    /// Sorted by descending token length so longest match always wins.
    entries: Vec<(String, Zeroizing<String>)>,
    /// Precomputed unique starting bytes for fast-path skipping.
    start_bytes: [bool; 256],
    pending: String,
}

impl StreamRehydrator {
    pub fn new(mut entries: Vec<(String, Zeroizing<String>)>) -> Self {
        entries.retain(|(tok, _)| !tok.is_empty());
        // Sort longest first so exact match checks prefer longer tokens
        entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        let mut start_bytes = [false; 256];
        for (tok, _) in &entries {
            if let Some(&b) = tok.as_bytes().first() {
                start_bytes[b as usize] = true;
            }
        }

        Self {
            entries,
            start_bytes,
            pending: String::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Feeds an incoming text delta and returns all bytes safe to emit immediately.
    pub fn push(&mut self, delta: &str) -> String {
        if self.entries.is_empty() {
            return delta.to_string();
        }
        if delta.is_empty() {
            return String::new();
        }

        self.pending.push_str(delta);
        self.drain_safe(false)
    }

    /// Flushes any buffered suffix at end-of-stream (`[DONE]` or EOF), resolving any trailing match.
    pub fn flush(&mut self) -> String {
        if self.entries.is_empty() {
            return std::mem::take(&mut self.pending);
        }
        let mut out = self.drain_safe(true);
        out.push_str(&std::mem::take(&mut self.pending));
        out
    }

    fn drain_safe(&mut self, eof: bool) -> String {
        let mut emitted = String::with_capacity(self.pending.len());
        let mut pos = 0usize;
        let buf = self.pending.as_str();
        let bytes = buf.as_bytes();

        while pos < bytes.len() {
            // Fast skip bytes that cannot start any active placeholder
            if !self.start_bytes[bytes[pos] as usize] {
                let start = pos;
                pos += 1;
                while pos < bytes.len() && !self.start_bytes[bytes[pos] as usize] {
                    pos += 1;
                }
                // Advance to next UTF-8 char boundary if we landed inside a multibyte char
                // (cannot happen since ASCII start_bytes only stops on single-byte start or UTF-8 lead)
                emitted.push_str(&buf[start..pos]);
                continue;
            }

            let rem = &buf[pos..];

            // Check if any token is a strict prefix continuation past `rem` (ambiguity or partial token at end)
            let mut has_longer_prefix_match = false;
            let mut exact_match: Option<(usize, &str)> = None;

            for (tok, plain) in &self.entries {
                if rem.starts_with(tok.as_str()) {
                    if exact_match.is_none() {
                        exact_match = Some((tok.len(), plain.as_str()));
                    }
                } else if tok.starts_with(rem) {
                    // `rem` is a strict prefix of a longer active token (e.g. rem="<DN" for "<DNI_1>",
                    // or rem="198.51.100.1" when "198.51.100.10" also exists!)
                    has_longer_prefix_match = true;
                }
            }

            if !eof && has_longer_prefix_match {
                // Hold `buf[pos..]` until the next SSE chunk resolves the ambiguity
                break;
            }

            if let Some((tok_len, plain)) = exact_match {
                emitted.push_str(plain);
                pos += tok_len;
            } else {
                // Not a match and not a valid prefix: emit one UTF-8 char and continue
                let ch = rem.chars().next().unwrap();
                emitted.push(ch);
                pos += ch.len_utf8();
            }
        }

        if pos > 0 {
            self.pending.drain(..pos);
        }
        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn mk_entries(pairs: &[(&str, &str)]) -> Vec<(String, Zeroizing<String>)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
            .collect()
    }

    #[test]
    fn rehydrates_one_char_at_a_time_and_resolves_prefix_ambiguity() {
        let entries = mk_entries(&[
            ("<DNI_1>", "12345678Z"),
            ("<DNI_10>", "87654321X"),
            ("198.51.100.1", "10.0.0.1"),
            ("198.51.100.10", "10.0.0.10"),
        ]);
        let input = "Hola ñ <DNI_1>, <DNI_10>, IPs 198.51.100.10 y 198.51.100.1 fin";
        let expected = "Hola ñ 12345678Z, 87654321X, IPs 10.0.0.10 y 10.0.0.1 fin";

        let mut reh = StreamRehydrator::new(entries);
        let mut out = String::new();
        for ch in input.chars() {
            let mut tmp = [0u8; 4];
            out.push_str(&reh.push(ch.encode_utf8(&mut tmp)));
        }
        out.push_str(&reh.flush());
        assert_eq!(out, expected);
    }

    proptest! {
        #[test]
        fn arbitrary_chunk_splits_preserve_exact_rehydration(
            split_sizes in prop::collection::vec(1usize..12, 1..60)
        ) {
            let entries = mk_entries(&[
                ("<DNI_1>", "12345678Z"),
                ("<IBAN_1>", "ES91 2100 0418 4502 0005 1332"),
                ("198.51.100.1", "192.168.10.42"),
                ("198.51.100.10", "192.168.10.99"),
                ("user_1@anon.invalid", "álex.ñ@empresa.es"),
            ]);
            let input = "Estimado user_1@anon.invalid: su <DNI_1> y cuenta <IBAN_1> \
                         conectan a 198.51.100.10 y 198.51.100.1 sin corrupción <NO_ES_TOKEN> 🚀.";
            let expected = "Estimado álex.ñ@empresa.es: su 12345678Z y cuenta ES91 2100 0418 4502 0005 1332 \
                            conectan a 192.168.10.99 y 192.168.10.42 sin corrupción <NO_ES_TOKEN> 🚀.";

            let chars: Vec<char> = input.chars().collect();
            let mut reh = StreamRehydrator::new(entries);
            let mut out = String::new();
            let mut idx = 0usize;
            let mut step = 0usize;

            while idx < chars.len() {
                let sz = split_sizes[step % split_sizes.len()];
                let end = (idx + sz).min(chars.len());
                let chunk: String = chars[idx..end].iter().collect();
                out.push_str(&reh.push(&chunk));
                idx = end;
                step += 1;
            }
            out.push_str(&reh.flush());
            prop_assert_eq!(out, expected);
        }
    }
}
