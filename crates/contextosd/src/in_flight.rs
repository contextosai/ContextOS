//! Effects run to completion once sent.
//!
//! A tool call's dispatch runs on its own task, which the request only awaits. When the
//! request is cancelled (the request timeout fires, the client disconnects, or the
//! server stops accepting connections), the dispatch still finishes and records its
//! outcome. Otherwise a cancelled future would stop between sending the call and
//! recording what the provider did, which leaves an effect of unknown outcome that only
//! reconciliation can settle. Shutdown waits for these tasks, up to
//! `[server] drain_timeout_ms`, before the process exits.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

/// Dispatches that are running, whether or not their request is still waiting.
#[derive(Debug, Default)]
pub struct InFlight {
    count: AtomicUsize,
    idle: Notify,
}

struct Entered(Arc<InFlight>);

impl Drop for Entered {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

impl InFlight {
    /// How many dispatches are running now.
    pub fn count(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    /// Runs `work` on its own task and waits for it. Dropping the returned future does
    /// not cancel `work`. `None` only if the task panicked.
    pub async fn run<T, F>(self: &Arc<Self>, work: F) -> Option<T>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        self.count.fetch_add(1, Ordering::AcqRel);
        let entered = Entered(self.clone());
        tokio::spawn(async move {
            let _entered = entered;
            work.await
        })
        .await
        .ok()
    }

    /// Waits until no dispatch is running, or `within` passes. Returns whether all
    /// finished.
    pub async fn drained(&self, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let idle = self.idle.notified();
            tokio::pin!(idle);
            idle.as_mut().enable();
            if self.count() == 0 {
                return true;
            }
            if tokio::time::timeout_at(deadline, idle).await.is_err() {
                return self.count() == 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn work_finishes_after_its_caller_gives_up() {
        let in_flight = Arc::new(InFlight::default());
        let done = Arc::new(AtomicUsize::new(0));
        let (release, wait) = tokio::sync::oneshot::channel::<()>();
        let finished = done.clone();
        let caller = {
            let in_flight = in_flight.clone();
            tokio::spawn(async move {
                in_flight
                    .run(async move {
                        let _ = wait.await;
                        finished.fetch_add(1, Ordering::AcqRel);
                    })
                    .await
            })
        };
        tokio::task::yield_now().await;
        assert_eq!(in_flight.count(), 1);
        caller.abort();
        let _ = caller.await;
        assert!(!in_flight.drained(Duration::from_millis(20)).await);
        release.send(()).unwrap();
        assert!(in_flight.drained(Duration::from_secs(5)).await);
        assert_eq!(done.load(Ordering::Acquire), 1);
        assert_eq!(in_flight.count(), 0);
    }

    #[tokio::test]
    async fn returns_the_result_and_reports_idle() {
        let in_flight = Arc::new(InFlight::default());
        assert_eq!(in_flight.run(async { 7 }).await, Some(7));
        assert!(in_flight.drained(Duration::ZERO).await);
    }
}
