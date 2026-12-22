use std::cmp::Ordering as CmpOrdering;
use std::collections::BinaryHeap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_core::Priority;
use aegis_telemetry::TelemetryStore;
use tokio::sync::oneshot;

#[derive(Debug, thiserror::Error)]
pub enum SchedulerError {
    #[error("upstream queue is full (max_queue_depth={0})")]
    QueueFull(usize),
    #[error("timed out waiting in upstream queue after {0} ms")]
    QueueTimeout(u64),
}

struct Waiter {
    priority: Priority,
    seq: u64,
    tx: oneshot::Sender<()>,
}

impl PartialEq for Waiter {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority && self.seq == other.seq
    }
}
impl Eq for Waiter {}

impl PartialOrd for Waiter {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for Waiter {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.priority
            .cmp(&other.priority)
            // Lower seq means older waiter -> higher priority in BinaryHeap (max-heap)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

struct Inner {
    in_flight: usize,
    next_seq: u64,
    waiters: BinaryHeap<Waiter>,
}

pub struct UpstreamScheduler {
    upstream_name: String,
    max_in_flight: usize,
    max_queue_depth: usize,
    queue_timeout: Duration,
    telemetry: Arc<TelemetryStore>,
    inner: Mutex<Inner>,
}

pub struct UpstreamPermit {
    scheduler: Arc<UpstreamScheduler>,
}

impl Drop for UpstreamPermit {
    fn drop(&mut self) {
        self.scheduler.release();
    }
}

impl UpstreamScheduler {
    pub fn new(
        upstream_name: String,
        max_in_flight: usize,
        max_queue_depth: usize,
        queue_timeout_ms: u64,
        telemetry: Arc<TelemetryStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            upstream_name,
            max_in_flight: max_in_flight.max(1),
            max_queue_depth,
            queue_timeout: Duration::from_millis(queue_timeout_ms.max(100)),
            telemetry,
            inner: Mutex::new(Inner {
                in_flight: 0,
                next_seq: 0,
                waiters: BinaryHeap::new(),
            }),
        })
    }

    pub async fn acquire(
        self: &Arc<Self>,
        priority: Priority,
    ) -> Result<(UpstreamPermit, u64), SchedulerError> {
        let start = Instant::now();
        let rx = {
            let mut guard = self.inner.lock().expect("scheduler mutex poisoned");
            if guard.in_flight < self.max_in_flight {
                guard.in_flight += 1;
                self.telemetry.set_upstream_inflight(&self.upstream_name, 1);
                return Ok((
                    UpstreamPermit {
                        scheduler: Arc::clone(self),
                    },
                    0,
                ));
            }
            if guard.waiters.len() >= self.max_queue_depth {
                return Err(SchedulerError::QueueFull(self.max_queue_depth));
            }
            let seq = guard.next_seq;
            guard.next_seq += 1;
            let (tx, rx) = oneshot::channel();
            guard.waiters.push(Waiter { priority, seq, tx });
            self.telemetry.set_upstream_queued(&self.upstream_name, 1);
            rx
        };

        let res = tokio::time::timeout(self.queue_timeout, rx).await;
        self.telemetry.set_upstream_queued(&self.upstream_name, -1);

        match res {
            Ok(Ok(())) => {
                // Slot was handed directly to us by `release()`.
                Ok((
                    UpstreamPermit {
                        scheduler: Arc::clone(self),
                    },
                    start.elapsed().as_millis() as u64,
                ))
            }
            _ => Err(SchedulerError::QueueTimeout(
                self.queue_timeout.as_millis() as u64,
            )),
        }
    }

    fn release(&self) {
        let mut guard = self.inner.lock().expect("scheduler mutex poisoned");
        while let Some(waiter) = guard.waiters.pop() {
            if waiter.tx.send(()).is_ok() {
                // Transfer in_flight ownership directly to the woken waiter.
                return;
            }
            // Waiter timed out or was cancelled; continue popping.
        }
        guard.in_flight = guard.in_flight.saturating_sub(1);
        self.telemetry
            .set_upstream_inflight(&self.upstream_name, -1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::AegisConfig;

    #[tokio::test]
    async fn high_priority_overtakes_low_priority() {
        let cfg = AegisConfig::default();
        let tel = Arc::new(TelemetryStore::new(&cfg));
        let sched = UpstreamScheduler::new("basalt-local".into(), 1, 8, 5_000, tel);

        // Hold the only slot
        let (p0, wait0) = sched.acquire(Priority::Normal).await.unwrap();
        assert_eq!(wait0, 0);

        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let s_low = Arc::clone(&sched);
        let o_low = Arc::clone(&order);
        let t_low = tokio::spawn(async move {
            let (_p, _) = s_low.acquire(Priority::Low).await.unwrap();
            o_low.lock().unwrap().push("low");
        });

        // Give low task a moment to enqueue first
        tokio::time::sleep(Duration::from_millis(20)).await;

        let s_high = Arc::clone(&sched);
        let o_high = Arc::clone(&order);
        let t_high = tokio::spawn(async move {
            let (_p, _) = s_high.acquire(Priority::High).await.unwrap();
            o_high.lock().unwrap().push("high");
        });

        tokio::time::sleep(Duration::from_millis(20)).await;

        // Release slot -> high must run before low
        drop(p0);
        t_high.await.unwrap();
        t_low.await.unwrap();

        assert_eq!(*order.lock().unwrap(), vec!["high", "low"]);
    }
}
