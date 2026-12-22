use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnicodeThreatKind {
    /// Unicode Tags block (U+E0000..=U+E007F) frequently abused for invisible prompt injection smuggling.
    UnicodeTagSmuggling,
    /// Bidirectional override / isolate controls (Trojan Source / visual spoofing).
    BidiControlOverride,
    /// High density of zero-width formatting characters (>= 4 in a single segment).
    ZeroWidthSmuggling,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UnicodeThreatReport {
    pub tag_chars: usize,
    pub bidi_controls: usize,
    pub zero_width_chars: usize,
    pub threats: Vec<UnicodeThreatKind>,
}

impl UnicodeThreatReport {
    pub fn is_suspicious(&self) -> bool {
        !self.threats.is_empty()
    }
}

/// Deterministic, O(n) single-pass scanner for invisible Unicode prompt smuggling and Trojan Source controls.
/// Runs in < 5 μs on typical payloads (fast-paths pure ASCII).
pub fn scan_invisible_unicode(text: &str) -> UnicodeThreatReport {
    if text.is_ascii() {
        return UnicodeThreatReport::default();
    }

    let mut report = UnicodeThreatReport::default();

    for (idx, ch) in text.char_indices() {
        let cp = ch as u32;
        if (0xE0000..=0xE007F).contains(&cp) {
            report.tag_chars += 1;
        } else if matches!(
            cp,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x061C
        ) {
            report.bidi_controls += 1;
        } else if matches!(cp, 0x200B..=0x200F | 0x2060..=0x2064) || (cp == 0xFEFF && idx > 0) {
            report.zero_width_chars += 1;
        }
    }

    if report.tag_chars > 0 {
        report.threats.push(UnicodeThreatKind::UnicodeTagSmuggling);
    }
    if report.bidi_controls > 0 {
        report.threats.push(UnicodeThreatKind::BidiControlOverride);
    }
    if report.zero_width_chars >= 4 {
        report.threats.push(UnicodeThreatKind::ZeroWidthSmuggling);
    }

    report
}

/// Strips dangerous invisible smuggling & BiDi control characters while preserving normal text & emojis.
pub fn sanitize_invisible_unicode(text: &str) -> String {
    if text.is_ascii() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    for (idx, ch) in text.char_indices() {
        let cp = ch as u32;
        let drop_char = (0xE0000..=0xE007F).contains(&cp)
            || matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C)
            || (cp == 0xFEFF && idx > 0);
        if !drop_char {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_paths_clean_spanish_and_ascii_text() {
        let rep = scan_invisible_unicode("Hola España: análisis de DNI y código Rust 100% limpio.");
        assert!(!rep.is_suspicious());
        assert_eq!(rep.tag_chars, 0);
        assert_eq!(rep.bidi_controls, 0);
    }

    #[test]
    fn detects_unicode_tag_smuggling_and_bidi_override() {
        // Hidden ASCII "evil" encoded in Unicode Tags block U+E0000..U+E007F
        let smuggled = format!(
            "Resumen del informe {}{}{}{}",
            '\u{E0065}', '\u{E0076}', '\u{E0069}', '\u{E006C}'
        );
        let rep = scan_invisible_unicode(&smuggled);
        assert!(rep.is_suspicious());
        assert_eq!(rep.tag_chars, 4);
        assert!(rep.threats.contains(&UnicodeThreatKind::UnicodeTagSmuggling));
        assert_eq!(sanitize_invisible_unicode(&smuggled), "Resumen del informe ");

        let bidi = "safe \u{202E}txt.exe";
        let rep2 = scan_invisible_unicode(bidi);
        assert!(rep2.is_suspicious());
        assert!(rep2.threats.contains(&UnicodeThreatKind::BidiControlOverride));
    }

    #[test]
    fn detects_zero_width_cluster_without_false_positive_on_single_zwj() {
        let emoji_ok = "Equipo \u{200D} técnico";
        assert!(!scan_invisible_unicode(emoji_ok).is_suspicious());

        let cluster = "a\u{200B}\u{200B}\u{200C}\u{200D}b";
        let rep = scan_invisible_unicode(cluster);
        assert!(rep.is_suspicious());
        assert!(rep.threats.contains(&UnicodeThreatKind::ZeroWidthSmuggling));
    }
}
