use std::collections::VecDeque;
use std::time::{Duration, Instant};

use dashmap::DashMap;

/// Sliding-window Requests-Per-Minute (RPM) rate limiter keyed by API key / user.
pub struct RpmLimiter {
    windows: DashMap<String, VecDeque<Instant>>,
}

impl RpmLimiter {
    pub fn new() -> Self {
        Self {
            windows: DashMap::new(),
        }
    }

    /// Checks and records a request against `limit_rpm`.
    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate limit exceeded.
    pub fn check_and_record(&self, subject: &str, limit_rpm: u32) -> Result<(), u64> {
        if limit_rpm == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);

        let mut entry = self.windows.entry(subject.to_string()).or_default();
        while let Some(&front) = entry.front() {
            if now.duration_since(front) >= window {
                entry.pop_front();
            } else {
                break;
            }
        }

        if entry.len() >= limit_rpm as usize {
            let retry_after = entry
                .front()
                .map(|&f| window.saturating_sub(now.duration_since(f)).as_secs().max(1))
                .unwrap_or(1);
            return Err(retry_after);
        }

        entry.push_back(now);
        Ok(())
    }
}

impl Default for RpmLimiter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_rpm_limit_and_returns_retry_after() {
        let limiter = RpmLimiter::new();
        assert!(limiter.check_and_record("user-a", 2).is_ok());
        assert!(limiter.check_and_record("user-a", 2).is_ok());
        let err = limiter.check_and_record("user-a", 2).unwrap_err();
        assert!((1..=60).contains(&err));
        // Independent user is unaffected
        assert!(limiter.check_and_record("user-b", 2).is_ok());
    }
}
