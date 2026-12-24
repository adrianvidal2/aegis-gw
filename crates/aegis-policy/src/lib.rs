pub mod engine;
pub mod hitl;
pub mod ifc;
pub mod learning;
pub mod unicode;

pub use engine::{PolicyEngine, PolicyVerdict, classify_tool_capabilities};
pub use hitl::{HitlDecisionInput, HitlFeedbackLabel, HitlOutcome, HitlPendingItem, HitlQueue};
pub use ifc::{SessionTaintEntry, SessionTaintSnapshot, SessionTaintTracker};
pub use learning::{
    LearningFeedbackRecord, LearningRecommendationsReport, LearningStore, ThresholdRecommendation,
    compute_recommendations_from_records, load_feedback_jsonl, write_feedback_jsonl,
};
pub use unicode::{
    UnicodeThreatKind, UnicodeThreatReport, sanitize_invisible_unicode, scan_invisible_unicode,
};
