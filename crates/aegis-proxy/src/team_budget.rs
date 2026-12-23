use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_core::TeamPolicyConfig;
use chrono::Utc;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TeamUsageSnapshot {
    pub team: String,
    pub utc_day: String,
    pub tokens_used_today: u64,
    /// `None` means unlimited budget.
    pub daily_token_budget: Option<u64>,
    pub unlimited: bool,
    pub remaining_tokens: Option<u64>,
    pub pct_used: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_mode: Option<String>,
    pub allowed_models: Vec<String>,
    pub denied_tools: Vec<String>,
}

/// Lock-free UTC daily per-team token budget tracker & FinOps ledger.
/// Teams with `daily_token_budget = None` or `Some(0)` have unlimited budget
/// while still tracking exact token consumption.
pub struct TeamBudgetTracker {
    usage: DashMap<(String, String), AtomicU64>,
    exceeded_total: AtomicU64,
}

impl TeamBudgetTracker {
    pub fn new() -> Self {
        Self {
            usage: DashMap::new(),
            exceeded_total: AtomicU64::new(0),
        }
    }

    fn current_utc_day() -> String {
        Utc::now().format("%Y-%m-%d").to_string()
    }

    /// Checks whether `team` is within its finite daily budget.
    /// Returns `Ok(())` if unlimited (`None` / `Some(0)`) or strictly below budget;
    /// returns `Err((used_today, budget))` if exceeded.
    pub fn check_budget(&self, team: &str, finite_budget: Option<u64>) -> Result<(), (u64, u64)> {
        let Some(limit) = finite_budget.filter(|&b| b > 0) else {
            return Ok(());
        };
        let day = Self::current_utc_day();
        let used = self
            .usage
            .get(&(team.to_string(), day))
            .map(|e| e.value().load(Ordering::Relaxed))
            .unwrap_or(0);
        if used >= limit {
            self.exceeded_total.fetch_add(1, Ordering::Relaxed);
            Err((used, limit))
        } else {
            Ok(())
        }
    }

    /// Records consumed tokens (`prompt + completion`) for FinOps tracking and budget enforcement.
    pub fn record_tokens(&self, team: &str, tokens: u64) {
        if team.trim().is_empty() || tokens == 0 {
            return;
        }
        let day = Self::current_utc_day();
        let key = (team.to_string(), day);
        if let Some(entry) = self.usage.get(&key) {
            entry.value().fetch_add(tokens, Ordering::Relaxed);
        } else {
            self.usage
                .entry(key)
                .or_insert_with(|| AtomicU64::new(0))
                .fetch_add(tokens, Ordering::Relaxed);
        }
    }

    pub fn used_today(&self, team: &str) -> u64 {
        let day = Self::current_utc_day();
        self.usage
            .get(&(team.to_string(), day))
            .map(|e| e.value().load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn budget_exceeded_total(&self) -> u64 {
        self.exceeded_total.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self, policies: &BTreeMap<String, TeamPolicyConfig>) -> Vec<TeamUsageSnapshot> {
        let day = Self::current_utc_day();
        let mut teams: BTreeSet<String> = policies.keys().cloned().collect();
        for entry in self.usage.iter() {
            if entry.key().1 == day {
                teams.insert(entry.key().0.clone());
            }
        }

        let mut out = Vec::with_capacity(teams.len());
        for team in teams {
            let used = self.used_today(&team);
            let pol = policies.get(&team);
            let budget = pol.and_then(TeamPolicyConfig::finite_budget);
            let (remaining, pct) = match budget {
                Some(b) => (
                    Some(b.saturating_sub(used)),
                    Some(((used as f64 / b as f64) * 100.0).min(100.0)),
                ),
                None => (None, None),
            };
            out.push(TeamUsageSnapshot {
                team,
                utc_day: day.clone(),
                tokens_used_today: used,
                daily_token_budget: budget,
                unlimited: budget.is_none(),
                remaining_tokens: remaining,
                pct_used: pct,
                force_mode: pol
                    .and_then(|p| p.force_mode.as_ref())
                    .map(|m| format!("{m:?}").to_lowercase()),
                allowed_models: pol.map(|p| p.allowed_models.clone()).unwrap_or_default(),
                denied_tools: pol.map(|p| p.denied_tools.clone()).unwrap_or_default(),
            });
        }
        out
    }

    pub fn render_prometheus_metrics(&self, policies: &BTreeMap<String, TeamPolicyConfig>) -> String {
        let mut out = String::new();
        out.push_str(
            "# HELP aegis_team_budget_exceeded_total Requests rejected with HTTP 429 due to team daily token budget\n",
        );
        out.push_str("# TYPE aegis_team_budget_exceeded_total counter\n");
        out.push_str(&format!(
            "aegis_team_budget_exceeded_total {}\n",
            self.budget_exceeded_total()
        ));

        let snaps = self.snapshot(policies);
        if !snaps.is_empty() {
            out.push_str(
                "# HELP aegis_team_tokens_used_today Total prompt+completion tokens consumed today (UTC) per team\n",
            );
            out.push_str("# TYPE aegis_team_tokens_used_today gauge\n");
            for s in &snaps {
                out.push_str(&format!(
                    "aegis_team_tokens_used_today{{team=\"{}\",unlimited=\"{}\"}} {}\n",
                    s.team, s.unlimited, s.tokens_used_today
                ));
            }
        }
        out
    }
}

impl Default for TeamBudgetTracker {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_budget_tracks_usage_without_blocking() {
        let tracker = TeamBudgetTracker::new();
        tracker.record_tokens("clinical", 5_000_000);
        assert!(tracker.check_budget("clinical", None).is_ok());
        assert!(tracker.check_budget("clinical", Some(0)).is_ok());
        assert_eq!(tracker.used_today("clinical"), 5_000_000);
        assert_eq!(tracker.budget_exceeded_total(), 0);
    }

    #[test]
    fn finite_budget_blocks_once_exhausted() {
        let tracker = TeamBudgetTracker::new();
        tracker.record_tokens("contractors", 800);
        assert!(tracker.check_budget("contractors", Some(1000)).is_ok());
        tracker.record_tokens("contractors", 250);
        assert_eq!(
            tracker.check_budget("contractors", Some(1000)),
            Err((1050, 1000))
        );
        assert_eq!(tracker.budget_exceeded_total(), 1);
    }
}
