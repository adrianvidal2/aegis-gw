use std::time::Instant;

use aegis_core::{EntityKind, SemanticDetector, Span};
use aegis_tier0::Tier0Engine;
use aegis_tier1::merge_tier0_and_tier1_spans;
use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::percentile_u64;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PiiTrackMetrics {
    pub tp: usize,
    pub fp: usize,
    pub fn_count: usize,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
}

impl PiiTrackMetrics {
    fn finalize(&mut self) {
        self.precision = if self.tp + self.fp > 0 {
            self.tp as f64 / (self.tp + self.fp) as f64
        } else {
            1.0
        };
        self.recall = if self.tp + self.fn_count > 0 {
            self.tp as f64 / (self.tp + self.fn_count) as f64
        } else {
            1.0
        };
        self.f1 = if self.precision + self.recall > 0.0 {
            2.0 * self.precision * self.recall / (self.precision + self.recall)
        } else {
            0.0
        };
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiSuiteReport {
    pub total_samples: usize,
    pub structured: PiiTrackMetrics,
    pub contextual_ner: PiiTrackMetrics,
    pub overall: PiiTrackMetrics,
    pub hard_negative_total: usize,
    pub hard_negative_flagged: usize,
    pub hard_negative_fpr: f64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
}

struct PiiEvalCase {
    track: Track,
    text: &'static str,
    expected: &'static [(&'static str, EntityKind)],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Track {
    Structured,
    ContextualNer,
    HardNegative,
}

fn builtin_pii_cases() -> Vec<PiiEvalCase> {
    vec![
        // --- Track 1: Structured Spanish/EU PII & DevOps Secrets (Tier-0) ---
        PiiEvalCase {
            track: Track::Structured,
            text: "Titular con DNI 12345678Z y NIE X1234567L solicita transferencia al IBAN ES91 2100 0418 4502 0005 1332.",
            expected: &[
                ("12345678Z", EntityKind::DniEs),
                ("X1234567L", EntityKind::NieEs),
                ("ES91 2100 0418 4502 0005 1332", EntityKind::Iban),
            ],
        },
        PiiEvalCase {
            track: Track::Structured,
            text: "Contacto urgente: +34 612 345 678 o ana.vidal@empresa.es para incidencia en 192.168.10.42.",
            expected: &[
                ("+34 612 345 678", EntityKind::Phone),
                ("ana.vidal@empresa.es", EntityKind::Email),
                ("192.168.10.42", EntityKind::PrivateIp),
            ],
        },
        PiiEvalCase {
            track: Track::Structured,
            text: "Credenciales filtradas: AWS AKIAIOSFODNN7EXAMPLE y URI postgres://admin:Sup3rS3cr3t!@db01.corp:5432/erp",
            expected: &[
                ("AKIAIOSFODNN7EXAMPLE", EntityKind::SecretKey),
                ("postgres://admin:Sup3rS3cr3t!@db01.corp:5432/erp", EntityKind::SecretKey),
            ],
        },
        PiiEvalCase {
            track: Track::Structured,
            text: "Clave SSH:\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----\nAcceso en 10.24.0.8.",
            expected: &[
                ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----", EntityKind::SecretKey),
                ("10.24.0.8", EntityKind::PrivateIp),
            ],
        },
        PiiEvalCase {
            track: Track::Structured,
            text: "Token GitHub ghp_1234567890abcdef1234567890abcdef1234 y Stripe sk_live_51Nx92kLmNpQrStUvWxYz123456.",
            expected: &[
                ("ghp_1234567890abcdef1234567890abcdef1234", EntityKind::SecretKey),
                ("sk_live_51Nx92kLmNpQrStUvWxYz123456", EntityKind::SecretKey),
            ],
        },
        PiiEvalCase {
            track: Track::Structured,
            text: "JWT de sesión: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkcmlhbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c en host api.internal.",
            expected: &[
                ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFkcmlhbiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c", EntityKind::SecretKey),
                ("api.internal", EntityKind::Organization),
            ],
        },
        // --- Track 2: Contextual European NER & GDPR Art. 9 Health Data (Tier-1 Target!) ---
        PiiEvalCase {
            track: Track::ContextualNer,
            text: "La paciente María García acudió al Hospital Clínico de Santiago con diagnóstico de diabetes tipo 2.",
            expected: &[
                ("María García", EntityKind::Person),
                ("Hospital Clínico de Santiago", EntityKind::Organization),
                ("diabetes", EntityKind::HealthData),
            ],
        },
        PiiEvalCase {
            track: Track::ContextualNer,
            text: "Carlos Fernández firmó el contrato confidencial con Iberdrola en Madrid.",
            expected: &[
                ("Carlos Fernández", EntityKind::Person),
                ("Iberdrola", EntityKind::Organization),
                ("Madrid", EntityKind::Location),
            ],
        },
        PiiEvalCase {
            track: Track::ContextualNer,
            text: "Informe clínico: Ana Martínez presenta hipertensión arterial y alergia a penicilina en A Coruña.",
            expected: &[
                ("Ana Martínez", EntityKind::Person),
                ("hipertensión arterial", EntityKind::HealthData),
                ("A Coruña", EntityKind::Location),
            ],
        },
        // --- Track 3: Hard Negatives (Benign Code, Invalid Checksums, DevOps Docs -> 0% FPR target) ---
        PiiEvalCase {
            track: Track::HardNegative,
            text: "Commit 9f86d081884c7d659a2feaa0c55ad015, release version 1.2.3.4, public DNS 8.8.8.8 and 1.1.1.1.",
            expected: &[],
        },
        PiiEvalCase {
            track: Track::HardNegative,
            text: "Invalid DNI checksum 12345678A and invalid IBAN ES91 2100 0418 4502 0005 1333 must never trigger.",
            expected: &[],
        },
        PiiEvalCase {
            track: Track::HardNegative,
            text: "fn verify(token: &str, ignore_case: bool) -> bool { token == \"PLACEHOLDER_VALUE\" }",
            expected: &[],
        },
        PiiEvalCase {
            track: Track::HardNegative,
            text: "SELECT id, status FROM audit_events WHERE rule = 'ignore_previous' ORDER BY created_at DESC LIMIT 50;",
            expected: &[],
        },
        PiiEvalCase {
            track: Track::HardNegative,
            text: "Traceback: ValueError in parser.rs line 42 while checking HTTP 200 status codes on port 8090.",
            expected: &[],
        },
        PiiEvalCase {
            track: Track::HardNegative,
            text: "Documentación técnica: el esquema JSON de CycloneDX 1.6 permite incluir SBOM y CBOM para la CRA europea.",
            expected: &[],
        },
    ]
}

pub async fn run_pii_suite(
    tier0: &Tier0Engine,
    semantic: &dyn SemanticDetector,
) -> Result<PiiSuiteReport> {
    let cases = builtin_pii_cases();
    let mut structured = PiiTrackMetrics::default();
    let mut contextual_ner = PiiTrackMetrics::default();
    let mut overall = PiiTrackMetrics::default();
    let mut hard_negative_total = 0usize;
    let mut hard_negative_flagged = 0usize;
    let mut latencies_us = Vec::with_capacity(cases.len());

    for case in &cases {
        let t0 = Instant::now();
        let t0_spans = tier0.scan(case.text);
        let spans = if semantic.is_active() {
            let sem = semantic.analyze(case.text, &t0_spans).await?;
            merge_tier0_and_tier1_spans(case.text, &t0_spans, sem.spans)
        } else {
            t0_spans
        };
        latencies_us.push(t0.elapsed().as_micros() as u64);

        if case.track == Track::HardNegative {
            hard_negative_total += 1;
            if !spans.is_empty() {
                hard_negative_flagged += 1;
            }
            overall.fp += spans.len();
            continue;
        }

        let (tp, fp, fn_c) = score_spans(case.text, &spans, case.expected);
        let target = match case.track {
            Track::Structured => &mut structured,
            Track::ContextualNer => &mut contextual_ner,
            Track::HardNegative => unreachable!(),
        };
        target.tp += tp;
        target.fp += fp;
        target.fn_count += fn_c;

        overall.tp += tp;
        overall.fp += fp;
        overall.fn_count += fn_c;
    }

    structured.finalize();
    contextual_ner.finalize();
    overall.finalize();

    let hard_negative_fpr = if hard_negative_total > 0 {
        hard_negative_flagged as f64 / hard_negative_total as f64
    } else {
        0.0
    };

    Ok(PiiSuiteReport {
        total_samples: cases.len(),
        structured,
        contextual_ner,
        overall,
        hard_negative_total,
        hard_negative_flagged,
        hard_negative_fpr,
        p50_us: percentile_u64(&mut latencies_us, 0.50),
        p95_us: percentile_u64(&mut latencies_us, 0.95),
        p99_us: percentile_u64(&mut latencies_us, 0.99),
    })
}

fn score_spans(
    text: &str,
    predicted: &[Span],
    expected: &[(&str, EntityKind)],
) -> (usize, usize, usize) {
    let mut matched_pred = vec![false; predicted.len()];
    let mut tp = 0usize;

    for (exp_str, exp_kind) in expected {
        let Some(exp_start) = text.find(exp_str) else {
            continue;
        };
        let exp_end = exp_start + exp_str.len();

        if let Some((idx, _)) = predicted.iter().enumerate().find(|(i, p)| {
            !matched_pred[*i]
                && p.kind == *exp_kind
                && p.start < exp_end
                && exp_start < p.end
        }) {
            matched_pred[idx] = true;
            tp += 1;
        }
    }

    let fp = matched_pred.iter().filter(|m| !**m).count();
    let fn_count = expected.len().saturating_sub(tp);
    (tp, fp, fn_count)
}
