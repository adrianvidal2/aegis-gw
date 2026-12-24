pub mod evasion;
pub mod validators;

use std::cmp::Reverse;
use std::net::{Ipv4Addr, Ipv6Addr};

use aegis_core::{AnonymizerConfig, EntityKind, Span};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use anyhow::Result;
use regex_automata::meta::Regex;

use crate::validators::{
    is_internal_ipv4, shannon_entropy, validate_cif, validate_dni, validate_iban,
    validate_luhn_card, validate_nie, validate_nuss,
};

/// Fast, ReDoS-proof deterministic PII & secrets detector (< 50 μs on typical payloads, < 2 MiB RAM).
///
/// Low-level DFA discipline:
/// - Avoids large bounded quantifiers (`{16,8192}`, `{1,253}`, `{16,128}`) which cause NFA/DFA
///   state explosion in finite-automaton engines; instead uses compact `+`/`*` DFAs with exact
///   length & algorithmic checksum validation in Rust.
/// - Guards pattern groups with vectorized byte pre-checks (`@`, `.`, digit counts, Aho-Corasick).
pub struct Tier0Engine {
    uri_cred_re: Regex,
    known_secret_re: Regex,
    jwt_re: Regex,
    generic_secret_re: Regex,
    iban_re: Regex,
    card_re: Regex,
    dni_re: Regex,
    nie_re: Regex,
    cif_re: Regex,
    nuss_re: Regex,
    email_re: Regex,
    phone_es_re: Regex,
    ipv4_re: Regex,
    ipv6_re: Regex,
    internal_domain_re: Option<Regex>,
    custom_ac: Option<AhoCorasick>,
    secret_trigger_ac: AhoCorasick,
}

impl Tier0Engine {
    pub fn new(cfg: &AnonymizerConfig) -> Result<Self> {
        // All patterns deliberately avoid large `{m,n}` repetitions to keep DFA tables tiny (< 1 MiB)
        let uri_cred_re = Regex::new(
            r"(?i)\b(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql)://[^\s:/@]+:[^\s/@]+@[^\s'<>]+",
        )?;
        let known_secret_re = Regex::new(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]+|gh[pousr]_[A-Za-z0-9_]+|github_pat_[A-Za-z0-9_]+|glpat-[A-Za-z0-9_\-]+|hf_[A-Za-z0-9]+|npm_[A-Za-z0-9]+|pypi-[A-Za-z0-9_\-]+|whsec_[A-Za-z0-9]+|pplx-[A-Za-z0-9]+|SG\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+|sk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_\-]+|(?:sk|rk)_(?:live|test)_[0-9A-Za-z]+|AIza[0-9A-Za-z\-_]+|xox[baprs]-[0-9A-Za-z\-]+)\b",
        )?;
        let jwt_re = Regex::new(r"\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")?;
        let generic_secret_re = Regex::new(
            r#"(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|bearer)\s*(?:=|:|\s)\s*["']?([A-Za-z0-9_\-+/=.]+)["']?"#,
        )?;
        let iban_re = Regex::new(r"\b[A-Za-z]{2}\d{2}(?:[ \-]?[A-Za-z0-9]{4})+(?:[ \-]?[A-Za-z0-9]{1,4})?\b")?;
        let card_re = Regex::new(r"\b[3456]\d{3}(?:[ \-]?\d{4})+(?:[ \-]?\d{1,4})?\b")?;
        let dni_re = Regex::new(r"\b\d{8}[ \-]?[A-Za-z]\b")?;
        let nie_re = Regex::new(r"\b[XYZxyz][ \-]?\d{7}[ \-]?[A-Za-z]\b")?;
        let cif_re =
            Regex::new(r"\b[ABCDEFGHJNPQRSUVWabcdefghjnpqrsuvw][ \-]?\d{7}[ \-]?[0-9A-Ja-j]\b")?;
        let nuss_re = Regex::new(r"\b\d{2}[ /\-]?\d{8}[ /\-]?\d{2}\b")?;
        let email_re = Regex::new(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]+\b")?;
        let phone_es_re = Regex::new(
            r"(?:(?:\+|00)34[ \-.]?[6789]\d{2}[ \-.]?\d{3}[ \-.]?\d{3}|\b[67]\d{2}[ \-]\d{3}[ \-]\d{3}\b)",
        )?;
        let ipv4_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b")?;
        let ipv6_re = Regex::new(r"(?i)\b(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[0-9a-f:]+(?:/\d{1,3})?\b")?;

        let internal_domain_re = if cfg.internal_domains.is_empty() {
            None
        } else {
            let escaped: Vec<String> = cfg
                .internal_domains
                .iter()
                .filter(|d| !d.trim().is_empty())
                .map(|d| regex_escape(d.trim()))
                .collect();
            if escaped.is_empty() {
                None
            } else {
                let pat = format!(
                    r"(?i)\b[a-z0-9][a-z0-9.\-]*(?:{})\b",
                    escaped.join("|")
                );
                Some(Regex::new(&pat)?)
            }
        };

        let custom_terms: Vec<&str> = cfg
            .custom_terms
            .iter()
            .map(String::as_str)
            .filter(|s| s.trim().len() >= 2)
            .collect();
        let custom_ac = if custom_terms.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .match_kind(MatchKind::LeftmostLongest)
                    .build(&custom_terms)?,
            )
        };

        // Fast SIMD pre-trigger to skip secret regexes completely on normal prose
        let secret_trigger_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build([
                "-----BEGIN ",
                "://",
                "AKIA",
                "ASIA",
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "glpat-",
                "hf_",
                "npm_",
                "pypi-",
                "whsec_",
                "pplx-",
                "SG.",
                "sk-",
                "sk_live_",
                "sk_test_",
                "rk_live_",
                "AIza",
                "xox",
                "eyJ",
                "api_key",
                "api-key",
                "apikey",
                "secret",
                "token",
                "password",
                "passwd",
                "bearer",
            ])?;

        Ok(Self {
            uri_cred_re,
            known_secret_re,
            jwt_re,
            generic_secret_re,
            iban_re,
            card_re,
            dni_re,
            nie_re,
            cif_re,
            nuss_re,
            email_re,
            phone_es_re,
            ipv4_re,
            ipv6_re,
            internal_domain_re,
            custom_ac,
            secret_trigger_ac,
        })
    }

    /// Scans `text` and returns non-overlapping, UTF-8-boundary-safe entity spans sorted by `start`.
    pub fn scan(&self, text: &str) -> Vec<Span> {
        if text.is_empty() {
            return Vec::new();
        }
        let bytes = text.as_bytes();
        let mut spans = Vec::new();

        // Single ultra-fast byte pass to determine which pattern groups can possibly match
        let mut digit_count: usize = 0;
        let mut has_at = false;
        let mut has_dot = false;
        let mut has_colon = false;
        for &b in bytes {
            if b.is_ascii_digit() {
                digit_count += 1;
            } else if b == b'@' {
                has_at = true;
            } else if b == b'.' {
                has_dot = true;
            } else if b == b':' {
                has_colon = true;
            }
        }

        // 1. Secrets (guarded by SIMD Aho-Corasick trigger)
        if self.secret_trigger_ac.find(text).is_some() {
            scan_pem_private_keys(text, &mut spans);

            if bytes.windows(3).any(|w| w == b"://") {
                for m in self.uri_cred_re.find_iter(text) {
                    if m.len() <= 512 {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::SecretKey,
                            0.99,
                            "tier0:uri_cred",
                        );
                    }
                }
            }

            for m in self.known_secret_re.find_iter(text) {
                let slice = &text[m.start()..m.end()];
                if is_valid_known_secret(slice) && shannon_entropy(slice) >= 3.0 {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::SecretKey,
                        0.99,
                        "tier0:secret_prefix",
                    );
                }
            }

            if has_dot {
                for m in self.jwt_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    let parts: Vec<&str> = slice.split('.').collect();
                    if parts.len() == 3 && parts.iter().all(|p| p.len() >= 10) {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::SecretKey,
                            0.98,
                            "tier0:jwt",
                        );
                    }
                }
            }

            let mut caps = self.generic_secret_re.create_captures();
            let mut pos = 0;
            while pos < text.len() {
                let input = regex_automata::Input::new(text).range(pos..);
                self.generic_secret_re.captures(input, &mut caps);
                if !caps.is_match() {
                    break;
                }
                let full = caps.get_match().unwrap();
                if let Some(group) = caps.get_group(1) {
                    let candidate = &text[group.start..group.end];
                    if (16..=128).contains(&candidate.len())
                        && !candidate.starts_with('<')
                        && !candidate.ends_with('>')
                        && shannon_entropy(candidate) >= 3.6
                        && has_mixed_char_classes(candidate)
                    {
                        push_span(
                            &mut spans,
                            group.start,
                            group.end,
                            EntityKind::SecretKey,
                            0.92,
                            "tier0:entropy_secret",
                        );
                    }
                }
                pos = full.end().max(pos + 1);
            }
        }

        // 2. Checksum-validated Financial & Spanish/EU Identifiers (skip completely if < 7 digits)
        if digit_count >= 7 {
            if digit_count >= 12 {
                for m in self.iban_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    if let Some(valid_len) = trim_to_valid_prefix(slice, 42, 15, validate_iban) {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.start() + valid_len,
                            EntityKind::Iban,
                            1.0,
                            "tier0:iban_mod97",
                        );
                    }
                }
                for m in self.card_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    if let Some(valid_len) =
                        trim_to_valid_prefix(slice, 25, 13, validate_luhn_card)
                    {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.start() + valid_len,
                            EntityKind::CreditCard,
                            0.98,
                            "tier0:luhn",
                        );
                    }
                }
                for m in self.nuss_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    if validate_nuss(slice) {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::NussEs,
                            0.98,
                            "tier0:nuss_mod97",
                        );
                    }
                }
            }

            if digit_count >= 8 {
                for m in self.dni_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    if validate_dni(slice) {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::DniEs,
                            0.99,
                            "tier0:dni_mod23",
                        );
                    }
                }
            }

            for m in self.nie_re.find_iter(text) {
                let slice = &text[m.start()..m.end()];
                if validate_nie(slice) {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::NieEs,
                        0.99,
                        "tier0:nie_mod23",
                    );
                }
            }
            for m in self.cif_re.find_iter(text) {
                let slice = &text[m.start()..m.end()];
                if validate_cif(slice) {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::CifEs,
                        0.97,
                        "tier0:cif_ctrl",
                    );
                }
            }
            if digit_count >= 9 {
                for m in self.phone_es_re.find_iter(text) {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::Phone,
                        0.94,
                        "tier0:phone_es",
                    );
                }
            }
        }

        // 3. Contact & Infrastructure (guarded by `@` and `.` pre-checks)
        if has_at && has_dot {
            for m in self.email_re.find_iter(text) {
                let slice = &text[m.start()..m.end()];
                if slice.len() <= 254
                    && !slice.ends_with("@anon.invalid")
                    && slice
                        .rsplit('.')
                        .next()
                        .is_some_and(|tld| (2..=24).contains(&tld.len()))
                {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::Email,
                        0.98,
                        "tier0:email",
                    );
                }
            }
        }

        if has_dot {
            if digit_count >= 4 {
                for m in self.ipv4_re.find_iter(text) {
                    let slice = &text[m.start()..m.end()];
                    let ip_part = slice.split('/').next().unwrap_or(slice);
                    if let Ok(ip) = ip_part.parse::<Ipv4Addr>()
                        && is_internal_ipv4(ip)
                    {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::PrivateIp,
                            0.97,
                            "tier0:rfc1918",
                        );
                    }
                }
            }
            if let Some(ref re) = self.internal_domain_re {
                for m in re.find_iter(text) {
                    if m.len() <= 253 {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::Organization,
                            0.92,
                            "tier0:internal_domain",
                        );
                    }
                }
            }
        }

        if has_colon {
            for m in self.ipv6_re.find_iter(text) {
                let slice = &text[m.start()..m.end()];
                let ip_part = slice.split('/').next().unwrap_or(slice);
                if let Ok(ip) = ip_part.parse::<Ipv6Addr>() {
                    let seg0 = ip.segments()[0];
                    let is_ula = (seg0 & 0xfe00) == 0xfc00;
                    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
                    if is_ula || is_link_local {
                        push_span(
                            &mut spans,
                            m.start(),
                            m.end(),
                            EntityKind::PrivateIp,
                            0.97,
                            "tier0:ipv6_private",
                        );
                    }
                }
            }
        }

        // 4. Custom client dictionary (word-boundary enforced)
        if let Some(ref ac) = self.custom_ac {
            for m in ac.find_iter(text) {
                if is_word_boundary(text, m.start(), m.end()) {
                    push_span(
                        &mut spans,
                        m.start(),
                        m.end(),
                        EntityKind::Custom,
                        0.95,
                        "tier0:custom_dict",
                    );
                }
            }
        }

        resolve_overlaps(text, spans)
    }
}

/// Zero-DFA, < 1 μs byte scanner for PEM/SSH private key blocks.
fn scan_pem_private_keys(text: &str, spans: &mut Vec<Span>) {
    let mut cursor = 0usize;
    while let Some(rel_start) = text[cursor..].find("-----BEGIN ") {
        let start = cursor + rel_start;
        let Some(rel_hdr_end) = text[start..].find("-----") else {
            break;
        };
        // Find closing `-----` of the BEGIN line (skip the opening 5 dashes)
        let after_begin = start + 11;
        let Some(rel_line_close) = text[after_begin..].find("-----") else {
            break;
        };
        let header_end = after_begin + rel_line_close + 5;
        let header = &text[start..header_end];
        if header.contains("PRIVATE KEY") && !header.contains('\n') {
            if let Some(rel_end_marker) = text[header_end..].find("-----END ") {
                let end_marker_start = header_end + rel_end_marker;
                let after_end_prefix = end_marker_start + 9;
                if let Some(rel_end_close) = text[after_end_prefix..].find("-----") {
                    let end = after_end_prefix + rel_end_close + 5;
                    let footer = &text[end_marker_start..end];
                    if footer.contains("PRIVATE KEY") && end - start <= 16384 {
                        push_span(spans, start, end, EntityKind::SecretKey, 1.0, "tier0:pem");
                        cursor = end;
                        continue;
                    }
                }
            }
        }
        let _ = rel_hdr_end;
        cursor = header_end.max(start + 1);
    }
}

fn is_valid_known_secret(s: &str) -> bool {
    if s.starts_with("AKIA") || s.starts_with("ASIA") {
        return s.len() == 20;
    }
    if s.starts_with("AIza") {
        return s.len() == 39;
    }
    if s.starts_with("ghp_")
        || s.starts_with("gho_")
        || s.starts_with("ghu_")
        || s.starts_with("ghs_")
        || s.starts_with("ghr_")
    {
        return s.len() >= 34;
    }
    if s.starts_with("github_pat_") {
        return s.len() >= 40;
    }
    if s.starts_with("glpat-") {
        return s.len() >= 24;
    }
    if s.starts_with("hf_") || s.starts_with("npm_") {
        return s.len() >= 34;
    }
    if s.starts_with("pypi-") {
        return s.len() >= 40;
    }
    if s.starts_with("whsec_") {
        return s.len() >= 32;
    }
    if s.starts_with("pplx-") {
        return s.len() >= 36;
    }
    if s.starts_with("SG.") {
        return s.len() >= 50;
    }
    if s.starts_with("sk-") {
        return s.len() >= 23;
    }
    if s.starts_with("sk_live_")
        || s.starts_with("sk_test_")
        || s.starts_with("rk_live_")
        || s.starts_with("rk_test_")
    {
        return s.len() >= 28;
    }
    if s.starts_with("xox") {
        return s.len() >= 24;
    }
    false
}

/// Resolves greedy trailing word/digit capture (e.g. `"ES91 ... 1332 y"` or `"4532 ... 6467 2026"`)
/// by trimming trailing space/hyphen-separated tokens until the algorithmic checksum succeeds.
fn trim_to_valid_prefix(
    slice: &str,
    max_len: usize,
    min_len: usize,
    validator: fn(&str) -> bool,
) -> Option<usize> {
    let mut candidate = slice;
    loop {
        if candidate.len() <= max_len && validator(candidate) {
            return Some(candidate.len());
        }
        // Trim one trailing space/hyphen-delimited group and retry
        let sep_pos = candidate.rfind([' ', '-'])?;
        candidate = &candidate[..sep_pos];
        if candidate.len() < min_len {
            return None;
        }
    }
}

fn push_span(
    spans: &mut Vec<Span>,
    start: usize,
    end: usize,
    kind: EntityKind,
    confidence: f32,
    source: &str,
) {
    if start < end {
        spans.push(Span {
            start,
            end,
            kind,
            confidence,
            source: source.to_string(),
        });
    }
}

fn kind_priority(kind: EntityKind) -> u8 {
    match kind {
        EntityKind::SecretKey => 100,
        EntityKind::Iban => 95,
        EntityKind::CreditCard => 92,
        EntityKind::DniEs | EntityKind::NieEs | EntityKind::CifEs | EntityKind::NussEs => 90,
        EntityKind::Email => 85,
        EntityKind::PrivateIp => 80,
        EntityKind::Phone => 75,
        EntityKind::HealthData => 72,
        EntityKind::Custom => 70,
        EntityKind::Organization | EntityKind::Person | EntityKind::Location => 60,
    }
}

/// Resolves overlapping spans deterministically in O(n log n) while validating UTF-8 char boundaries.
pub fn resolve_overlaps(text: &str, mut spans: Vec<Span>) -> Vec<Span> {
    spans.retain(|s| {
        s.start < s.end
            && s.end <= text.len()
            && text.is_char_boundary(s.start)
            && text.is_char_boundary(s.end)
    });
    spans.sort_by_key(|s| {
        (
            s.start,
            Reverse(kind_priority(s.kind)),
            Reverse(s.end - s.start),
        )
    });

    let mut out: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(prev) = out.last_mut()
            && span.start < prev.end
        {
            let prev_score = (kind_priority(prev.kind), prev.end - prev.start);
            let cur_score = (kind_priority(span.kind), span.end - span.start);
            if cur_score > prev_score {
                *prev = span;
            }
            continue;
        }
        out.push(span);
    }
    out
}

fn has_mixed_char_classes(s: &str) -> bool {
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = s.bytes().any(|b| b.is_ascii_digit());
    (has_upper as u8 + has_lower as u8 + has_digit as u8) >= 2
}

fn is_word_boundary(text: &str, start: usize, end: usize) -> bool {
    let left_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_alphanumeric() && c != '_');
    let right_ok = text[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_alphanumeric() && c != '_');
    left_ok && right_ok
}

fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        if matches!(
            c,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_spanish_pii_secrets_pem_and_utf8_offsets() {
        let mut cfg = AnonymizerConfig::default();
        cfg.custom_terms = vec!["ProyectoFenrir".to_string()];
        let engine = Tier0Engine::new(&cfg).unwrap();

        let text = "Ñoño llamó desde +34 612 345 678 con DNI 12345678Z, IBAN ES91 2100 0418 4502 0005 1332, \
                    correo ana@empresa.es, servidor 192.168.10.42 (db01.corp), clave AKIAIOSFODNN7EXAMPLE, \
                    -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY----- \
                    y acceso a ProyectoFenrir.";
        let spans = engine.scan(text);

        let kinds: Vec<EntityKind> = spans.iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&EntityKind::Phone));
        assert!(kinds.contains(&EntityKind::DniEs));
        assert!(kinds.contains(&EntityKind::Iban));
        assert!(kinds.contains(&EntityKind::Email));
        assert!(kinds.contains(&EntityKind::PrivateIp));
        assert!(kinds.contains(&EntityKind::Organization));
        assert!(kinds.iter().filter(|k| **k == EntityKind::SecretKey).count() == 2);
        assert!(kinds.contains(&EntityKind::Custom));

        for s in &spans {
            let slice = &text[s.start..s.end];
            assert!(!slice.is_empty());
        }
    }

    #[test]
    fn avoids_false_positives_on_hard_negatives() {
        let engine = Tier0Engine::new(&AnonymizerConfig::default()).unwrap();
        let benign = "Commit 9f86d081884c7d659a2feaa0c55ad015, version 1.2.3.4, \
                      public DNS 8.8.8.8, public IPv6 2001:4860:4860::8888, \
                      URL https://docs.rs/tokio, vars hf_cache npm_config, \
                      invalid DNI 12345678A, invalid IBAN ES91 2100 0418 4502 0005 1333, \
                      token=PLACEHOLDER_VALUE";
        let spans = engine.scan(benign);
        assert!(
            spans.is_empty(),
            "expected no false positives, got: {spans:?}"
        );
    }

    #[test]
    fn detects_modern_saas_tokens_http_uri_creds_and_private_ipv6() {
        let engine = Tier0Engine::new(&AnonymizerConfig::default()).unwrap();
        let text = "Connect via https://admin:Sup3rS3cretPass@git.internal/repo using \
                    glpat-AbCdEf1234567890XyZwVuTs, \
                    hf_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789, \
                    npm_9876543210aBcDeFgHiJkLmNoPqRsTuVwXyZ, \
                    whsec_1a2b3c4d5e6f7g8h9i0jKlMnOpQrStUvWx, \
                    on ULA host fd12:3456:789a::1 and link-local fe80::1ff:fe23:4567:890a.";
        let spans = engine.scan(text);
        let secrets = spans.iter().filter(|s| s.kind == EntityKind::SecretKey).count();
        let priv_ips = spans.iter().filter(|s| s.kind == EntityKind::PrivateIp).count();
        assert_eq!(secrets, 5, "expected 5 secrets, got: {spans:?}");
        assert_eq!(priv_ips, 2, "expected 2 private IPv6s, got: {spans:?}");
    }

    #[test]
    fn detects_iban_and_card_followed_by_short_words_or_year() {
        let engine = Tier0Engine::new(&AnonymizerConfig::default()).unwrap();
        let text = "Cuenta IBAN ES91 2100 0418 4502 0005 1332 y tarjeta 4532 1488 0343 6464 2026 para pago.";
        let spans = engine.scan(text);
        let iban = spans
            .iter()
            .find(|s| s.kind == EntityKind::Iban)
            .expect("IBAN followed by ' y ' must not be swallowed");
        assert_eq!(&text[iban.start..iban.end], "ES91 2100 0418 4502 0005 1332");
        let card = spans
            .iter()
            .find(|s| s.kind == EntityKind::CreditCard)
            .expect("Luhn card followed by ' 2026' must not be swallowed");
        assert_eq!(&text[card.start..card.end], "4532 1488 0343 6464");
    }
}
