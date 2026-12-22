/// A UTF-8-boundary-safe slice of an input document for bounded-latency ONNX inference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextWindow<'a> {
    pub byte_offset: usize,
    pub slice: &'a str,
}

/// Splits `text` into overlapping UTF-8-safe windows capped at `max_windows` (anti-DoS guard).
/// Guarantees `window.byte_offset` and `window.byte_offset + window.slice.len()` are valid UTF-8 boundaries.
pub fn split_sliding_windows<'a>(
    text: &'a str,
    max_window_chars: usize,
    stride_chars: usize,
    max_windows: usize,
) -> Vec<TextWindow<'a>> {
    if text.is_empty() || max_windows == 0 {
        return Vec::new();
    }
    let max_chars = max_window_chars.max(64);
    let stride = stride_chars.clamp(32, max_chars);

    let char_offsets: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
    let total_chars = char_offsets.len();
    if total_chars <= max_chars {
        return vec![TextWindow {
            byte_offset: 0,
            slice: text,
        }];
    }

    let mut windows = Vec::with_capacity(max_windows.min((total_chars / stride) + 1));
    let mut start_char = 0usize;

    while start_char < total_chars && windows.len() < max_windows {
        let end_char = (start_char + max_chars).min(total_chars);
        let byte_start = char_offsets[start_char];
        let byte_end = if end_char == total_chars {
            text.len()
        } else {
            char_offsets[end_char]
        };
        windows.push(TextWindow {
            byte_offset: byte_start,
            slice: &text[byte_start..byte_end],
        });
        if end_char == total_chars {
            break;
        }
        start_char += stride;
    }

    windows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_utf8_spanish_text_safely_and_caps_max_windows() {
        let text = "Ñoño envía información confidencial. ".repeat(100);
        let windows = split_sliding_windows(&text, 200, 150, 4);
        assert_eq!(windows.len(), 4);
        for w in &windows {
            assert!(text.is_char_boundary(w.byte_offset));
            assert!(text.is_char_boundary(w.byte_offset + w.slice.len()));
            assert_eq!(&text[w.byte_offset..w.byte_offset + w.slice.len()], w.slice);
        }
    }
}
