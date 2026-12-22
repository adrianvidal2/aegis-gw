use aegis_core::{EntityKind, Span};
use aegis_tier0::resolve_overlaps;

/// Computes calibrated positive-class probability for a binary logit pair `[neg, pos]`.
pub fn softmax_binary_positive(logits: &[f32], temperature: f32) -> f32 {
    if logits.len() < 2 {
        return 0.0;
    }
    let temp = if temperature.is_finite() && temperature > 1e-4 {
        temperature
    } else {
        1.0
    };
    let a = logits[0] / temp;
    let b = logits[1] / temp;
    let max = a.max(b);
    let ea = (a - max).exp();
    let eb = (b - max).exp();
    let denom = ea + eb;
    if denom > 0.0 { eb / denom } else { 0.0 }
}

/// Decodes token-level BIO logits `[seq_len, num_labels]` aligned with byte `offsets` into
/// merged, UTF-8-boundary-safe `Span`s above `confidence_threshold`.
pub fn decode_bio_spans(
    text: &str,
    global_byte_offset: usize,
    offsets: &[(usize, usize)],
    ner_logits: &[f32],
    labels: &[String],
    confidence_threshold: f32,
) -> Vec<Span> {
    let num_labels = labels.len();
    if num_labels == 0 || offsets.is_empty() {
        return Vec::new();
    }
    let seq_len = offsets.len().min(ner_logits.len() / num_labels);
    let mut out = Vec::new();

    let mut cur_kind: Option<EntityKind> = None;
    let mut cur_start: usize = 0;
    let mut cur_end: usize = 0;
    let mut cur_prob_sum: f32 = 0.0;
    let mut cur_tok_count: usize = 0;

    let flush = |out: &mut Vec<Span>,
                 cur_kind: &mut Option<EntityKind>,
                 cur_start: usize,
                 cur_end: usize,
                 cur_prob_sum: f32,
                 cur_tok_count: usize| {
        if let Some(kind) = cur_kind.take()
            && cur_tok_count > 0
            && cur_start < cur_end
            && cur_end <= text.len()
            && text.is_char_boundary(cur_start)
            && text.is_char_boundary(cur_end)
        {
            let mean_conf = cur_prob_sum / (cur_tok_count as f32);
            if mean_conf >= confidence_threshold {
                let (healed_start, healed_end) = heal_word_boundaries(text, cur_start, cur_end);
                if healed_start < healed_end {
                    out.push(Span {
                        start: global_byte_offset + healed_start,
                        end: global_byte_offset + healed_end,
                        kind,
                        confidence: mean_conf,
                        source: "tier1:onnx_ner".to_string(),
                    });
                }
            }
        }
    };

    for tok_idx in 0..seq_len {
        let (tok_start, tok_end) = offsets[tok_idx];
        // Skip special tokens ([CLS], [SEP], [PAD]) whose offsets are (0, 0)
        if tok_start >= tok_end || tok_end > text.len() {
            flush(
                &mut out,
                &mut cur_kind,
                cur_start,
                cur_end,
                cur_prob_sum,
                cur_tok_count,
            );
            cur_prob_sum = 0.0;
            cur_tok_count = 0;
            continue;
        }

        let row = &ner_logits[tok_idx * num_labels..(tok_idx + 1) * num_labels];
        let (best_idx, best_prob) = argmax_softmax(row);
        let label = labels[best_idx].as_str();

        if label == "O" {
            flush(
                &mut out,
                &mut cur_kind,
                cur_start,
                cur_end,
                cur_prob_sum,
                cur_tok_count,
            );
            cur_prob_sum = 0.0;
            cur_tok_count = 0;
            continue;
        }

        let (prefix, tag_name) = label.split_once('-').unwrap_or(("B", label));
        let Some(kind) = map_label_to_entity_kind(tag_name) else {
            flush(
                &mut out,
                &mut cur_kind,
                cur_start,
                cur_end,
                cur_prob_sum,
                cur_tok_count,
            );
            cur_prob_sum = 0.0;
            cur_tok_count = 0;
            continue;
        };

        let can_continue = prefix == "I"
            && cur_kind == Some(kind)
            && tok_start >= cur_end
            && (tok_start - cur_end) <= 2;

        if can_continue {
            cur_end = tok_end;
            cur_prob_sum += best_prob;
            cur_tok_count += 1;
        } else {
            flush(
                &mut out,
                &mut cur_kind,
                cur_start,
                cur_end,
                cur_prob_sum,
                cur_tok_count,
            );
            cur_kind = Some(kind);
            cur_start = tok_start;
            cur_end = tok_end;
            cur_prob_sum = best_prob;
            cur_tok_count = 1;
        }
    }

    flush(
        &mut out,
        &mut cur_kind,
        cur_start,
        cur_end,
        cur_prob_sum,
        cur_tok_count,
    );
    out
}

/// Deterministic fusion rule: Tier-0 checksum-verified spans ALWAYS take precedence over Tier-1.
/// Any Tier-1 span overlapping an existing Tier-0 span is dropped; surviving Tier-1 spans are merged
/// and resolved deterministically via `resolve_overlaps`.
pub fn merge_tier0_and_tier1_spans(
    text: &str,
    tier0_spans: &[Span],
    tier1_spans: Vec<Span>,
) -> Vec<Span> {
    let mut combined = Vec::with_capacity(tier0_spans.len() + tier1_spans.len());
    combined.extend_from_slice(tier0_spans);

    for s1 in tier1_spans {
        let overlaps_tier0 = tier0_spans
            .iter()
            .any(|s0| s1.start < s0.end && s0.start < s1.end);
        if !overlaps_tier0 {
            combined.push(s1);
        }
    }

    resolve_overlaps(text, combined)
}

fn heal_word_boundaries(text: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    // 1. Trim leading and trailing whitespace (SentencePiece/BPE tokens often include a leading space)
    while start < end {
        let Some(ch) = text[start..end].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            start += ch.len_utf8();
        } else {
            break;
        }
    }
    while start < end {
        let Some(ch) = text[start..end].chars().next_back() else {
            break;
        };
        if ch.is_whitespace() {
            end -= ch.len_utf8();
        } else {
            break;
        }
    }
    if start >= end {
        return (start, end);
    }

    // 2. Subword healing: if a span begins or ends mid-word (e.g., "ar" + "ritmia" -> "ritmia"),
    //    expand smoothly to the surrounding alphabetic word boundary (bounded to 16 bytes each side).
    if text[start..].chars().next().is_some_and(char::is_alphabetic) {
        let mut expanded = 0usize;
        while start > 0 && expanded < 16 {
            let Some(prev) = text[..start].chars().next_back() else {
                break;
            };
            if prev.is_alphabetic() {
                start -= prev.len_utf8();
                expanded += prev.len_utf8();
            } else {
                break;
            }
        }
    }
    if text[..end].chars().next_back().is_some_and(char::is_alphabetic) {
        let mut expanded = 0usize;
        while end < text.len() && expanded < 16 {
            let Some(next) = text[end..].chars().next() else {
                break;
            };
            if next.is_alphabetic() {
                end += next.len_utf8();
                expanded += next.len_utf8();
            } else {
                break;
            }
        }
    }

    (start, end)
}

fn argmax_softmax(row: &[f32]) -> (usize, f32) {
    let mut max_val = f32::NEG_INFINITY;
    let mut best_idx = 0usize;
    for (i, &v) in row.iter().enumerate() {
        if v > max_val {
            max_val = v;
            best_idx = i;
        }
    }
    let mut sum_exp = 0.0f32;
    for &v in row {
        sum_exp += (v - max_val).exp();
    }
    let prob = if sum_exp > 0.0 { 1.0 / sum_exp } else { 0.0 };
    (best_idx, prob)
}

fn map_label_to_entity_kind(tag: &str) -> Option<EntityKind> {
    match tag.to_ascii_uppercase().as_str() {
        "PER" | "PERSON" => Some(EntityKind::Person),
        "ORG" | "ORGANIZATION" => Some(EntityKind::Organization),
        "LOC" | "LOCATION" | "GPE" => Some(EntityKind::Location),
        "HEALTH" | "MED" | "MEDICAL" => Some(EntityKind::HealthData),
        "CUSTOM" | "LEGAL" => Some(EntityKind::Custom),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_bio_entities_and_preserves_tier0_precedence() {
        let text = "María García trabaja en Iberdrola (DNI 12345678Z)";
        let labels = vec![
            "O".into(),
            "B-PERSON".into(),
            "I-PERSON".into(),
            "B-ORG".into(),
            "I-ORG".into(),
        ];
        // Tokens: [CLS], "María", "García", "trabaja", "en", "Iberdrola", "12345678Z"
        let m_start = text.find("María").unwrap();
        let m_end = m_start + "María".len();
        let g_start = text.find("García").unwrap();
        let g_end = g_start + "García".len();
        let ib_start = text.find("Iberdrola").unwrap();
        let ib_end = ib_start + "Iberdrola".len();
        let dni_start = text.find("12345678Z").unwrap();
        let dni_end = dni_start + "12345678Z".len();

        let offsets = vec![
            (0, 0),
            (m_start, m_end),
            (g_start, g_end),
            (ib_start, ib_end),
            (dni_start, dni_end),
        ];

        // 5 tokens x 5 labels
        let logits = vec![
            5.0, 0.0, 0.0, 0.0, 0.0, // CLS -> O
            0.0, 6.0, 0.0, 0.0, 0.0, // María -> B-PERSON
            0.0, 0.0, 6.0, 0.0, 0.0, // García -> I-PERSON
            0.0, 0.0, 0.0, 6.0, 0.0, // Iberdrola -> B-ORG
            0.0, 0.0, 0.0, 6.0, 0.0, // 12345678Z falsely tagged ORG by Tier-1!
        ];

        let t1 = decode_bio_spans(text, 0, &offsets, &logits, &labels, 0.75);
        assert_eq!(t1.len(), 3);
        assert_eq!(&text[t1[0].start..t1[0].end], "María García");
        assert_eq!(t1[0].kind, EntityKind::Person);
        assert_eq!(&text[t1[1].start..t1[1].end], "Iberdrola");
        assert_eq!(t1[1].kind, EntityKind::Organization);

        // Tier-0 already detected 12345678Z as DniEs -> Tier-0 MUST win over Tier-1!
        let t0 = vec![Span {
            start: dni_start,
            end: dni_end,
            kind: EntityKind::DniEs,
            confidence: 0.99,
            source: "tier0:dni_mod23".into(),
        }];
        let merged = merge_tier0_and_tier1_spans(text, &t0, t1);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[2].kind, EntityKind::DniEs);
        assert_eq!(merged[2].source, "tier0:dni_mod23");
    }

    #[test]
    fn calibrates_binary_softmax_with_temperature() {
        let p_sharp = softmax_binary_positive(&[0.0, 4.0], 1.0);
        let p_cal = softmax_binary_positive(&[0.0, 4.0], 2.0);
        assert!(p_sharp > 0.98);
        assert!(p_cal < p_sharp && p_cal > 0.85);
    }

    #[test]
    fn heals_midword_subword_and_trims_leading_space() {
        let text = "La paciente ingresó por arritmia severa";
        let labels = vec!["O".into(), "B-HEALTH".into(), "I-HEALTH".into()];
        let ar_start = text.find(" ar").unwrap();
        let rit_start = text.find("rit").unwrap();
        let mia_start = text.find("mia").unwrap();
        let mia_end = mia_start + "mia".len();

        let offsets = vec![
            (0, 0),
            (ar_start, rit_start),   // " ar" mistakenly predicted O
            (rit_start, mia_start),  // "rit" predicted I-HEALTH
            (mia_start, mia_end),    // "mia" predicted I-HEALTH
        ];
        let logits = vec![
            5.0, 0.0, 0.0,
            4.0, 0.0, 0.0,
            0.0, 0.0, 6.0,
            0.0, 0.0, 6.0,
        ];
        let spans = decode_bio_spans(text, 0, &offsets, &logits, &labels, 0.75);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "arritmia");
        assert_eq!(spans[0].kind, EntityKind::HealthData);
    }
}
