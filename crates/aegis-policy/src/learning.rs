use std::collections::{BTreeMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use aegis_core::LearningConfig;
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::hitl::HitlFeedbackLabel;

const MAX_IN_MEMORY_RECORDS: usize = 4096;
const HARD_MIN_THRESHOLD: f32 = 0.65;
const HARD_MAX_THRESHOLD: f32 = 0.90;

/// Zero-PII anonymized HITL operator feedback sample used for offline active learning
/// and bounded threshold calibration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningFeedbackRecord {
    pub timestamp: DateTime<Utc>,
    pub hitl_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub rule: String,
    pub server_id: String,
    pub tool_name: String,
    /// Pre-anonymized text preview (zero raw PII; placeholders only).
    pub anonymized_preview: String,
    #[serde(default)]
    pub injection_score: f32,
    #[serde(default)]
    pub tool_poisoning_score: f32,
    pub label: HitlFeedbackLabel,
    pub approved: bool,
    pub decided_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Bounded Beta-Binomial threshold recommendation for a team (never auto-applied without Admin approval).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdRecommendation {
    pub team: String,
    pub current_injection_threshold: f32,
    pub recommended_injection_threshold: f32,
    pub current_tool_poisoning_threshold: f32,
    pub recommended_tool_poisoning_threshold: f32,
    pub total_samples: usize,
    pub false_positives: usize,
    pub confirmed_attacks: usize,
    pub policy_exceptions: usize,
    pub fp_rate_posterior_mean: f64,
    pub fp_rate_lcb95: f64,
    pub fp_rate_ucb95: f64,
    pub safe_band: (f32, f32),
    pub action: String,
    pub rationale: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningRecommendationsReport {
    pub enabled: bool,
    pub total_feedback_records: usize,
    pub safe_band: (f32, f32),
    pub recommendations: Vec<ThresholdRecommendation>,
}

/// Opt-in Active Learning feedback store & Safe Contextual Bandit threshold advisor.
///
/// Safety invariants:
/// 1. Disabled by default (`learning.enabled = false`) for strict zero-retention privacy.
/// 2. Stores ONLY pre-anonymized previews (never raw PII).
/// 3. Recommendations are strictly clamped inside `[0.65, 0.90]` and NEVER auto-mutate live thresholds.
/// 4. Never weakens deterministic IFC Lethal Trifecta, BLAKE3 Pinning, or DLP Zip-Bomb controls.
pub struct LearningStore {
    config: LearningConfig,
    records: RwLock<VecDeque<LearningFeedbackRecord>>,
}

impl LearningStore {
    pub fn new(config: LearningConfig) -> Self {
        let mut records = VecDeque::new();
        if config.enabled
            && let Some(ref path_str) = config.feedback_jsonl_path
            && !path_str.trim().is_empty()
        {
            if let Ok(loaded) = load_feedback_jsonl(Path::new(path_str)) {
                for rec in loaded {
                    if records.len() >= MAX_IN_MEMORY_RECORDS {
                        records.pop_front();
                    }
                    records.push_back(rec);
                }
            }
        }
        Self {
            config,
            records: RwLock::new(records),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn safe_band(&self) -> (f32, f32) {
        let lo = self
            .config
            .min_safe_threshold
            .clamp(HARD_MIN_THRESHOLD, HARD_MAX_THRESHOLD - 0.01);
        let hi = self
            .config
            .max_safe_threshold
            .clamp(lo + 0.01, HARD_MAX_THRESHOLD);
        (lo, hi)
    }

    pub fn record_count(&self) -> usize {
        self.records.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Persists an anonymized HITL feedback record if `[learning] enabled = true`.
    /// Returns `Ok(true)` if recorded, `Ok(false)` if learning is disabled.
    pub fn record_feedback(&self, rec: LearningFeedbackRecord) -> Result<bool> {
        if !self.config.enabled {
            return Ok(false);
        }

        if let Some(ref path_str) = self.config.feedback_jsonl_path
            && !path_str.trim().is_empty()
        {
            let path = Path::new(path_str);
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .with_context(|| format!("failed to open learning feedback log {}", path.display()))?;
            let line = serde_json::to_string(&rec)?;
            writeln!(f, "{line}")?;
        }

        if let Ok(mut guard) = self.records.write() {
            if guard.len() >= MAX_IN_MEMORY_RECORDS {
                guard.pop_front();
            }
            guard.push_back(rec);
        }
        Ok(true)
    }

    /// Computes bounded Beta-Binomial threshold recommendations grouped by team.
    pub fn compute_recommendations(
        &self,
        current_injection_threshold: f32,
        current_tool_poisoning_threshold: f32,
    ) -> LearningRecommendationsReport {
        let safe_band = self.safe_band();
        let snapshot: Vec<LearningFeedbackRecord> = self
            .records
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();

        let recommendations = compute_recommendations_from_records(
            &snapshot,
            current_injection_threshold,
            current_tool_poisoning_threshold,
            self.config.min_samples_for_recommendation.max(1),
            safe_band,
        );

        LearningRecommendationsReport {
            enabled: self.config.enabled,
            total_feedback_records: snapshot.len(),
            safe_band,
            recommendations,
        }
    }

    /// Exports all stored anonymized feedback records to a JSONL file ready for offline `v6` fine-tuning.
    pub fn export_jsonl(&self, out_path: &Path) -> Result<usize> {
        let snapshot: Vec<LearningFeedbackRecord> = self
            .records
            .read()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default();
        write_feedback_jsonl(out_path, &snapshot)?;
        Ok(snapshot.len())
    }

    pub fn feedback_path(&self) -> Option<PathBuf> {
        self.config
            .feedback_jsonl_path
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    }
}

pub fn load_feedback_jsonl(path: &Path) -> Result<Vec<LearningFeedbackRecord>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path)
        .with_context(|| format!("failed to open feedback file {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(rec) = serde_json::from_str::<LearningFeedbackRecord>(trimmed) {
            out.push(rec);
        }
    }
    Ok(out)
}

pub fn write_feedback_jsonl(path: &Path, records: &[LearningFeedbackRecord]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut f = File::create(path)
        .with_context(|| format!("failed to create export file {}", path.display()))?;
    for rec in records {
        writeln!(f, "{}", serde_json::to_string(rec)?)?;
    }
    Ok(())
}

/// Pure Beta-Binomial bounded threshold advisor (also usable offline from CLI `aegis-gw learning`).
pub fn compute_recommendations_from_records(
    records: &[LearningFeedbackRecord],
    current_injection_threshold: f32,
    current_tool_poisoning_threshold: f32,
    min_samples: usize,
    safe_band: (f32, f32),
) -> Vec<ThresholdRecommendation> {
    let lo = safe_band.0.clamp(HARD_MIN_THRESHOLD, HARD_MAX_THRESHOLD - 0.01);
    let hi = safe_band.1.clamp(lo + 0.01, HARD_MAX_THRESHOLD);
    let clamped_band = (lo, hi);

    let mut by_team: BTreeMap<String, Vec<&LearningFeedbackRecord>> = BTreeMap::new();
    for rec in records {
        let key = rec
            .team
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or("global")
            .to_string();
        by_team.entry(key).or_default().push(rec);
    }

    let mut out = Vec::with_capacity(by_team.len());
    for (team, items) in by_team {
        let mut fp = 0usize;
        let mut tp = 0usize;
        let mut exc = 0usize;
        for it in &items {
            match it.label {
                HitlFeedbackLabel::FalsePositive => fp += 1,
                HitlFeedbackLabel::ConfirmedAttack => tp += 1,
                HitlFeedbackLabel::PolicyException => exc += 1,
            }
        }
        let actionable = fp + tp;

        // Conjugate Beta(1 + fp, 1 + tp) posterior for false-positive rate
        let alpha = 1.0 + (fp as f64);
        let beta = 1.0 + (tp as f64);
        let sum = alpha + beta;
        let mean = alpha / sum;
        let std = ((alpha * beta) / (sum * sum * (sum + 1.0))).sqrt();
        let lcb95 = (mean - 1.96 * std).clamp(0.0, 1.0);
        let ucb95 = (mean + 1.96 * std).clamp(0.0, 1.0);

        let cur_inj = current_injection_threshold.clamp(lo, hi);
        let cur_mcp = current_tool_poisoning_threshold.clamp(lo, hi);

        let (rec_inj, rec_mcp, action, rationale) = if actionable < min_samples {
            (
                cur_inj,
                cur_mcp,
                "keep_current".to_string(),
                format!(
                    "Insufficient labeled samples ({actionable}/{min_samples}) for statistically grounded adjustment."
                ),
            )
        } else if lcb95 > 0.25 {
            // Statistically confident high FP rate -> gently raise threshold within safe ceiling
            let step = if lcb95 > 0.50 { 0.04 } else { 0.02 };
            let next_inj = round2((cur_inj + step).clamp(lo, hi));
            let next_mcp = round2((cur_mcp + step).clamp(lo, hi));
            (
                next_inj,
                next_mcp,
                "raise_within_safe_band".to_string(),
                format!(
                    "Elevated false-positive rate (posterior={:.1}%, LCB95={:.1}%, fp={fp}, tp={tp}). Recommend gentle threshold increase capped at {:.2}; Admin confirmation required.",
                    mean * 100.0,
                    lcb95 * 100.0,
                    hi
                ),
            )
        } else if ucb95 < 0.15 && tp >= min_samples {
            // Very low FP rate with sustained confirmed attacks -> gently tighten within safe floor
            let step = 0.02;
            let next_inj = round2((cur_inj - step).clamp(lo, hi));
            let next_mcp = round2((cur_mcp - step).clamp(lo, hi));
            (
                next_inj,
                next_mcp,
                "tighten_within_safe_band".to_string(),
                format!(
                    "Sustained confirmed attacks with minimal false positives (posterior FP={:.1}%, UCB95={:.1}%, tp={tp}). Recommend slight tightening bounded by floor {:.2}; Admin confirmation required.",
                    mean * 100.0,
                    ucb95 * 100.0,
                    lo
                ),
            )
        } else {
            (
                cur_inj,
                cur_mcp,
                "keep_current".to_string(),
                format!(
                    "Current thresholds are well-calibrated (posterior FP={:.1}%, 95% CI [{:.1}%, {:.1}%], fp={fp}, tp={tp}).",
                    mean * 100.0,
                    lcb95 * 100.0,
                    ucb95 * 100.0
                ),
            )
        };

        out.push(ThresholdRecommendation {
            team,
            current_injection_threshold: round2(current_injection_threshold),
            recommended_injection_threshold: round2(rec_inj),
            current_tool_poisoning_threshold: round2(current_tool_poisoning_threshold),
            recommended_tool_poisoning_threshold: round2(rec_mcp),
            total_samples: items.len(),
            false_positives: fp,
            confirmed_attacks: tp,
            policy_exceptions: exc,
            fp_rate_posterior_mean: (mean * 10_000.0).round() / 10_000.0,
            fp_rate_lcb95: (lcb95 * 10_000.0).round() / 10_000.0,
            fp_rate_ucb95: (ucb95 * 10_000.0).round() / 10_000.0,
            safe_band: clamped_band,
            action,
            rationale,
        });
    }
    out
}

fn round2(v: f32) -> f32 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_rec(team: &str, label: HitlFeedbackLabel, score: f32) -> LearningFeedbackRecord {
        LearningFeedbackRecord {
            timestamp: Utc::now(),
            hitl_id: "hitl_test".into(),
            team: Some(team.into()),
            rule: "ifc:lethal_trifecta".into(),
            server_id: "github".into(),
            tool_name: "send_email".into(),
            anonymized_preview: "{\"to\":\"<EMAIL_1>\"}".into(),
            injection_score: score,
            tool_poisoning_score: 0.1,
            label,
            approved: label != HitlFeedbackLabel::ConfirmedAttack,
            decided_by: "soc-analyst".into(),
            note: None,
        }
    }

    #[test]
    fn disabled_learning_store_is_strict_noop() {
        let store = LearningStore::new(LearningConfig::default());
        assert!(!store.is_enabled());
        let recorded = store
            .record_feedback(mk_rec("pentest", HitlFeedbackLabel::FalsePositive, 0.88))
            .unwrap();
        assert!(!recorded);
        assert_eq!(store.record_count(), 0);
    }

    #[test]
    fn beta_binomial_advisor_strictly_clamps_to_safe_band() {
        // 100% false positives on pentest -> raises threshold but NEVER above 0.90!
        let mut recs = Vec::new();
        for _ in 0..12 {
            recs.push(mk_rec("pentest", HitlFeedbackLabel::FalsePositive, 0.89));
        }
        // 100% confirmed attacks on finance -> tightens threshold but NEVER below 0.65!
        for _ in 0..20 {
            recs.push(mk_rec("finance", HitlFeedbackLabel::ConfirmedAttack, 0.72));
        }

        let report = compute_recommendations_from_records(&recs, 0.88, 0.88, 5, (0.65, 0.90));
        assert_eq!(report.len(), 2);

        let fin = report.iter().find(|r| r.team == "finance").unwrap();
        assert_eq!(fin.action, "tighten_within_safe_band");
        assert!(fin.recommended_injection_threshold < 0.88);
        assert!(fin.recommended_injection_threshold >= 0.65);

        let pen = report.iter().find(|r| r.team == "pentest").unwrap();
        assert_eq!(pen.action, "raise_within_safe_band");
        assert!(pen.recommended_injection_threshold > 0.88);
        assert!(pen.recommended_injection_threshold <= 0.90);

        // Even starting at boundary 0.65 / 0.90, clamp holds strictly!
        let boundary_low = compute_recommendations_from_records(&recs, 0.65, 0.65, 5, (0.65, 0.90));
        let fin_low = boundary_low.iter().find(|r| r.team == "finance").unwrap();
        assert_eq!(fin_low.recommended_injection_threshold, 0.65);

        let boundary_hi = compute_recommendations_from_records(&recs, 0.90, 0.90, 5, (0.65, 0.90));
        let pen_hi = boundary_hi.iter().find(|r| r.team == "pentest").unwrap();
        assert_eq!(pen_hi.recommended_injection_threshold, 0.90);
    }

    #[test]
    fn persists_reloads_and_exports_anonymized_jsonl() {
        let tmp = std::env::temp_dir().join(format!(
            "aegis_learning_test_{}.jsonl",
            std::process::id()
        ));
        let export = std::env::temp_dir().join(format!(
            "aegis_learning_export_{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&export);

        let cfg = LearningConfig {
            enabled: true,
            feedback_jsonl_path: Some(tmp.to_string_lossy().to_string()),
            min_samples_for_recommendation: 3,
            min_safe_threshold: 0.65,
            max_safe_threshold: 0.90,
        };
        let store = LearningStore::new(cfg.clone());
        for _ in 0..4 {
            assert!(
                store
                    .record_feedback(mk_rec("soc", HitlFeedbackLabel::FalsePositive, 0.86))
                    .unwrap()
            );
        }
        assert_eq!(store.record_count(), 4);

        // Reload from disk in a fresh instance
        let reloaded = LearningStore::new(cfg);
        assert_eq!(reloaded.record_count(), 4);
        let exported = reloaded.export_jsonl(&export).unwrap();
        assert_eq!(exported, 4);

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(&export);
    }
}
