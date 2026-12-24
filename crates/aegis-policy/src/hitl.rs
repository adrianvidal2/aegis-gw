use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HitlFeedbackLabel {
    FalsePositive,
    ConfirmedAttack,
    PolicyException,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlPendingItem {
    pub id: String,
    pub session_id: String,
    pub server_id: String,
    pub tool_name: String,
    pub arguments_preview: String,
    pub rule: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    #[serde(default)]
    pub injection_score: f32,
    #[serde(default)]
    pub tool_poisoning_score: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlDecisionInput {
    pub approved: bool,
    #[serde(default = "default_operator")]
    pub operator: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Optional structured SOC label for opt-in HITL Active Learning (`false_positive` | `confirmed_attack` | `policy_exception`).
    #[serde(default)]
    pub feedback_label: Option<HitlFeedbackLabel>,
}

fn default_operator() -> String {
    "operator".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum HitlOutcome {
    Approved { operator: String, note: Option<String> },
    Denied { operator: String, note: Option<String> },
    TimedOut,
}

struct PendingEntry {
    item: HitlPendingItem,
    tx: oneshot::Sender<HitlOutcome>,
}

/// Fail-closed asynchronous Human-in-the-Loop (HITL) approval gate.
/// Parks risky tool calls on a `oneshot` channel until an operator approves/denies via Control Plane
/// or `timeout_secs` expires (automatically failing closed with `HitlOutcome::TimedOut`).
pub struct HitlQueue {
    pending: DashMap<String, PendingEntry>,
    default_timeout: Duration,
}

impl HitlQueue {
    pub fn new(default_timeout_secs: u64) -> Self {
        Self {
            pending: DashMap::new(),
            default_timeout: Duration::from_secs(default_timeout_secs.max(1)),
        }
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn list_pending(&self) -> Vec<HitlPendingItem> {
        let mut items: Vec<HitlPendingItem> = self
            .pending
            .iter()
            .map(|e| e.value().item.clone())
            .collect();
        items.sort_by_key(|i| i.created_at);
        items
    }

    /// Parks the caller until an operator calls `decide(id, ...)` or the timeout expires.
    pub async fn request_approval(
        &self,
        session_id: String,
        server_id: String,
        tool_name: String,
        arguments_preview: String,
        rule: String,
        reason: String,
    ) -> (String, HitlOutcome) {
        self.request_approval_with_context(
            session_id,
            server_id,
            tool_name,
            arguments_preview,
            rule,
            reason,
            None,
            0.0,
            0.0,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn request_approval_with_context(
        &self,
        session_id: String,
        server_id: String,
        tool_name: String,
        arguments_preview: String,
        rule: String,
        reason: String,
        team: Option<String>,
        injection_score: f32,
        tool_poisoning_score: f32,
    ) -> (String, HitlOutcome) {
        let id = format!("hitl_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (tx, rx) = oneshot::channel();
        let item = HitlPendingItem {
            id: id.clone(),
            session_id,
            server_id,
            tool_name,
            arguments_preview,
            rule,
            reason,
            created_at: Utc::now(),
            timeout_secs: self.default_timeout.as_secs(),
            team,
            injection_score,
            tool_poisoning_score,
        };
        self.pending.insert(id.clone(), PendingEntry { item, tx });

        let outcome = match tokio::time::timeout(self.default_timeout, rx).await {
            Ok(Ok(dec)) => dec,
            Ok(Err(_)) | Err(_) => {
                self.pending.remove(&id);
                HitlOutcome::TimedOut
            }
        };
        (id, outcome)
    }

    /// Resolves a pending approval request. Returns `Some(item)` if found and notified.
    pub fn decide(&self, id: &str, input: HitlDecisionInput) -> Option<HitlPendingItem> {
        let (_, entry) = self.pending.remove(id)?;
        let outcome = if input.approved {
            HitlOutcome::Approved {
                operator: input.operator,
                note: input.note,
            }
        } else {
            HitlOutcome::Denied {
                operator: input.operator,
                note: input.note,
            }
        };
        let _ = entry.tx.send(outcome);
        Some(entry.item)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn approves_and_denies_live_and_fails_closed_on_timeout() {
        let q = Arc::new(HitlQueue::new(5));

        // 1. Live approval
        let q_wait = Arc::clone(&q);
        let waiter = tokio::spawn(async move {
            q_wait
                .request_approval(
                    "s1".into(),
                    "github".into(),
                    "send_email".into(),
                    "{}".into(),
                    "ifc:lethal_trifecta".into(),
                    "tainted".into(),
                )
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        let pending = q.list_pending();
        assert_eq!(pending.len(), 1);
        let id = pending[0].id.clone();

        assert!(
            q.decide(
                &id,
                HitlDecisionInput {
                    approved: true,
                    operator: "adrian".into(),
                    note: Some("verified".into()),
                    feedback_label: Some(HitlFeedbackLabel::FalsePositive),
                }
            )
            .is_some()
        );

        let (_, outcome) = waiter.await.unwrap();
        assert_eq!(
            outcome,
            HitlOutcome::Approved {
                operator: "adrian".into(),
                note: Some("verified".into()),
            }
        );

        // 2. Timeout fails closed
        let fast_q = HitlQueue::new(1);
        let (_, timed) = fast_q
            .request_approval(
                "s2".into(),
                "srv".into(),
                "exec".into(),
                "{}".into(),
                "rule".into(),
                "reason".into(),
            )
            .await;
        assert_eq!(timed, HitlOutcome::TimedOut);
        assert_eq!(fast_q.pending_count(), 0);
    }
}
