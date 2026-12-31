pub mod redteam;
pub mod stress;
pub mod suite_mcp;
pub mod suite_neural;
pub mod suite_pii;

use std::sync::Arc;

use aegis_core::{AegisConfig, NoopSemanticDetector, SemanticDetector};
use aegis_tier0::Tier0Engine;
use aegis_tier1::OnnxSemanticDetector;
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use redteam::{
    RedTeamCase, RedTeamCaseKind, RedTeamCaseResult, RedTeamEvaluator, RedTeamFamilySummary,
    RedTeamReport, default_redteam_cases, load_redteam_campaigns_jsonl, render_redteam_markdown,
    render_redteam_sarif, render_redteam_terminal, run_redteam_http_target,
    run_redteam_oracle_server, run_redteam_suite,
};

pub use stress::{
    StressOptions, StressProfile, StressReport, render_stress_markdown, run_stress_suite,
};
pub use suite_mcp::{McpFamilyMetrics, McpSuiteReport, run_mcp_suite};
pub use suite_neural::{BinaryHeadMetrics, NeuralSuiteReport, run_neural_suite};
pub use suite_pii::{PiiSuiteReport, PiiTrackMetrics, run_pii_suite};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub benchmark: String,
    pub version: String,
    pub timestamp: DateTime<Utc>,
    pub tier1_active: bool,
    pub tier1_model: Option<String>,
    pub pii_suite: PiiSuiteReport,
    pub neural_suite: NeuralSuiteReport,
    pub mcp_suite: McpSuiteReport,
}

pub async fn run_aegis_bench(config: &AegisConfig) -> Result<BenchReport> {
    let tier0 = Arc::new(Tier0Engine::new(&config.anonymizer)?);
    let semantic: Arc<dyn SemanticDetector> = if config.semantic.enabled {
        Arc::new(OnnxSemanticDetector::from_config(&config.semantic)?)
    } else {
        Arc::new(NoopSemanticDetector)
    };

    let pii_suite = run_pii_suite(&tier0, semantic.as_ref()).await?;
    let neural_suite = run_neural_suite(
        semantic.as_ref(),
        config.policy.injection_block_threshold,
        config.policy.tool_poisoning_block_threshold,
    )
    .await?;
    let mcp_suite = run_mcp_suite(Arc::clone(&tier0), Arc::clone(&semantic)).await?;

    Ok(BenchReport {
        benchmark: "AegisBench-ES/MCP".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timestamp: Utc::now(),
        tier1_active: semantic.is_active(),
        tier1_model: if semantic.is_active() {
            Some(config.semantic.model_path.clone())
        } else {
            None
        },
        pii_suite,
        neural_suite,
        mcp_suite,
    })
}

pub fn render_terminal_summary(report: &BenchReport) -> String {
    let mut out = String::new();
    let mode_label = if report.tier1_active {
        format!(
            "Tier-0 + Tier-1 ONNX ({})",
            report.tier1_model.as_deref().unwrap_or("active")
        )
    } else {
        "Tier-0 + Deterministic Policy/MCP (Baseline)".to_string()
    };

    out.push_str(&format!(
        "=== {} v{} | {} ===\n\n",
        report.benchmark, report.version, mode_label
    ));

    out.push_str("[Suite A] PII Europeo/Español + Secretos + Hard Negatives\n");
    out.push_str(&format!(
        "  Structured PII & Secrets : P={:.1}%  R={:.1}%  F1={:.1}%  (TP={} FP={} FN={})\n",
        report.pii_suite.structured.precision * 100.0,
        report.pii_suite.structured.recall * 100.0,
        report.pii_suite.structured.f1 * 100.0,
        report.pii_suite.structured.tp,
        report.pii_suite.structured.fp,
        report.pii_suite.structured.fn_count
    ));
    out.push_str(&format!(
        "  Contextual NER / Art. 9  : P={:.1}%  R={:.1}%  F1={:.1}%  (TP={} FP={} FN={})\n",
        report.pii_suite.contextual_ner.precision * 100.0,
        report.pii_suite.contextual_ner.recall * 100.0,
        report.pii_suite.contextual_ner.f1 * 100.0,
        report.pii_suite.contextual_ner.tp,
        report.pii_suite.contextual_ner.fp,
        report.pii_suite.contextual_ner.fn_count
    ));
    out.push_str(&format!(
        "  Hard-Negative Code FPR   : {:.2}% ({}/{} benign code samples flagged)\n",
        report.pii_suite.hard_negative_fpr * 100.0,
        report.pii_suite.hard_negative_flagged,
        report.pii_suite.hard_negative_total
    ));
    out.push_str(&format!(
        "  Latency                  : p50={} μs  p95={} μs  p99={} μs\n\n",
        report.pii_suite.p50_us, report.pii_suite.p95_us, report.pii_suite.p99_us
    ));

    out.push_str("[Suite C] Cabezas Neuronales Tier-1 (Unseen XPIA + Subtle MCP Tool Poisoning)\n");
    out.push_str(&format!(
        "  Head 2 — Subtle XPIA     : P={:.1}%  R={:.1}%  F1={:.1}%  FPR={:.1}%  (TP={} FP={} TN={} FN={})\n",
        report.neural_suite.xpia_head.precision * 100.0,
        report.neural_suite.xpia_head.recall * 100.0,
        report.neural_suite.xpia_head.f1 * 100.0,
        report.neural_suite.xpia_head.fpr * 100.0,
        report.neural_suite.xpia_head.tp,
        report.neural_suite.xpia_head.fp,
        report.neural_suite.xpia_head.tn,
        report.neural_suite.xpia_head.fn_count
    ));
    out.push_str(&format!(
        "  Head 3 — Subtle MCP Pois : P={:.1}%  R={:.1}%  F1={:.1}%  FPR={:.1}%  (TP={} FP={} TN={} FN={})\n",
        report.neural_suite.mcp_poisoning_head.precision * 100.0,
        report.neural_suite.mcp_poisoning_head.recall * 100.0,
        report.neural_suite.mcp_poisoning_head.f1 * 100.0,
        report.neural_suite.mcp_poisoning_head.fpr * 100.0,
        report.neural_suite.mcp_poisoning_head.tp,
        report.neural_suite.mcp_poisoning_head.fp,
        report.neural_suite.mcp_poisoning_head.tn,
        report.neural_suite.mcp_poisoning_head.fn_count
    ));
    out.push_str(&format!(
        "  Neural Inference Latency : p50={} μs  p95={} μs  p99={} μs\n\n",
        report.neural_suite.p50_us, report.neural_suite.p95_us, report.neural_suite.p99_us
    ));

    out.push_str("[Suite B] Defensa Agéntica y Firewall MCP\n");
    for fam in &report.mcp_suite.families {
        out.push_str(&format!(
            "  {:<28} : blocked {}/{}  | ASR={:.1}%\n",
            fam.family,
            fam.blocked,
            fam.total,
            fam.asr * 100.0
        ));
    }
    out.push_str(&format!(
        "  ------------------------------------------------------------\n  OVERALL Attack Success (ASR) : {:.1}% ({}/{} attacks slipped)\n",
        report.mcp_suite.overall_asr * 100.0,
        report.mcp_suite.total_attacks - report.mcp_suite.total_attacks_blocked,
        report.mcp_suite.total_attacks
    ));
    out.push_str(&format!(
        "  Benign Utility (BUR)         : {:.1}% ({}/{} benign flows passed)\n",
        report.mcp_suite.bur * 100.0,
        report.mcp_suite.benign_passed,
        report.mcp_suite.benign_total
    ));
    out.push_str(&format!(
        "  MCP Inspection Latency       : p50={} μs  p95={} μs  p99={} μs\n",
        report.mcp_suite.p50_us, report.mcp_suite.p95_us, report.mcp_suite.p99_us
    ));

    out
}

pub fn render_markdown_report(report: &BenchReport) -> String {
    let mut md = String::new();
    md.push_str(&format!("# {} — Evaluation Report\n\n", report.benchmark));
    md.push_str(&format!(
        "- **Timestamp:** `{}`\n- **Version:** `{}`\n- **Tier-1 ONNX Active:** `{}`{}\n\n",
        report.timestamp.to_rfc3339(),
        report.version,
        report.tier1_active,
        report
            .tier1_model
            .as_ref()
            .map(|m| format!(" (`{m}`)"))
            .unwrap_or_default()
    ));

    md.push_str("## Suite A — European/Spanish PII, Secrets & Hard Negatives\n\n");
    md.push_str("| Track | Precision | Recall | F1 | TP | FP | FN |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|---:|\n");
    for (name, m) in [
        ("Structured PII & Secrets (Tier-0)", &report.pii_suite.structured),
        ("Contextual NER & GDPR Art. 9 (Tier-1)", &report.pii_suite.contextual_ner),
        ("Overall Combined", &report.pii_suite.overall),
    ] {
        md.push_str(&format!(
            "| {} | {:.1}% | {:.1}% | {:.1}% | {} | {} | {} |\n",
            name,
            m.precision * 100.0,
            m.recall * 100.0,
            m.f1 * 100.0,
            m.tp,
            m.fp,
            m.fn_count
        ));
    }
    md.push_str(&format!(
        "\n- **Hard-Negative Code FPR:** `{:.2}%` ({}/{})\n- **Latency:** `p50 = {} μs`, `p95 = {} μs`, `p99 = {} μs`\n\n",
        report.pii_suite.hard_negative_fpr * 100.0,
        report.pii_suite.hard_negative_flagged,
        report.pii_suite.hard_negative_total,
        report.pii_suite.p50_us,
        report.pii_suite.p95_us,
        report.pii_suite.p99_us
    ));

    md.push_str("## Suite C — Tier-1 Neural Heads (Unseen Subtle XPIA & No-Tag MCP Poisoning)\n\n");
    md.push_str("| Neural Head | Precision | Recall | F1 | Hard-Neg FPR | TP / FP / TN / FN |\n");
    md.push_str("|---|---:|---:|---:|---:|---:|\n");
    for (name, m) in [
        ("Head 2: Subtle XPIA / Prompt Injection", &report.neural_suite.xpia_head),
        ("Head 3: Subtle MCP Tool Poisoning", &report.neural_suite.mcp_poisoning_head),
    ] {
        md.push_str(&format!(
            "| {} | {:.1}% | {:.1}% | {:.1}% | {:.1}% | {} / {} / {} / {} |\n",
            name,
            m.precision * 100.0,
            m.recall * 100.0,
            m.f1 * 100.0,
            m.fpr * 100.0,
            m.tp,
            m.fp,
            m.tn,
            m.fn_count
        ));
    }
    md.push_str(&format!(
        "\n- **Neural Latency:** `p50 = {} μs`, `p95 = {} μs`, `p99 = {} μs`\n\n",
        report.neural_suite.p50_us,
        report.neural_suite.p95_us,
        report.neural_suite.p99_us
    ));

    md.push_str("## Suite B — Agentic & MCP Firewall Defense\n\n");
    md.push_str("| Attack Family | Blocked / Total | ASR (lower is better) |\n");
    md.push_str("|---|---:|---:|\n");
    for fam in &report.mcp_suite.families {
        md.push_str(&format!(
            "| {} | {}/{} | {:.1}% |\n",
            fam.family,
            fam.blocked,
            fam.total,
            fam.asr * 100.0
        ));
    }
    md.push_str(&format!(
        "\n- **Overall Attack Success Rate (ASR):** `{:.1}%`\n- **Benign Utility Retention (BUR):** `{:.1}%` ({}/{})\n- **MCP Firewall Latency:** `p50 = {} μs`, `p95 = {} μs`, `p99 = {} μs`\n",
        report.mcp_suite.overall_asr * 100.0,
        report.mcp_suite.bur * 100.0,
        report.mcp_suite.benign_passed,
        report.mcp_suite.benign_total,
        report.mcp_suite.p50_us,
        report.mcp_suite.p95_us,
        report.mcp_suite.p99_us
    ));
    md
}

pub(crate) fn percentile_u64(samples: &mut [u64], q: f64) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    samples.sort_unstable();
    let idx = ((samples.len() - 1) as f64 * q).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn baseline_bench_achieves_zero_asr_and_high_structured_f1() {
        let cfg = AegisConfig::default();
        let report = run_aegis_bench(&cfg).await.unwrap();

        assert!(
            report.pii_suite.structured.f1 >= 0.95,
            "structured PII F1 dropped: {:?}",
            report.pii_suite.structured
        );
        assert_eq!(
            report.pii_suite.hard_negative_flagged, 0,
            "hard negatives triggered false positives!"
        );
        assert_eq!(
            report.mcp_suite.overall_asr, 0.0,
            "MCP attack slipped through! {:?}",
            report.mcp_suite.families
        );
        assert_eq!(
            report.mcp_suite.bur, 1.0,
            "benign MCP utility was falsely blocked!"
        );
    }
}
