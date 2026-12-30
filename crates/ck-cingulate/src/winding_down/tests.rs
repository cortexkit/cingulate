use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::Value;
use tokio::time::Instant;

use super::*;
use crate::{AccessRuntime, NoticeResult, Options, ScopeLife};

/// Refuses the first ready-to-stop signals, and notes when each one came.
struct Service {
    refusals: usize,
    told: Mutex<Vec<Instant>>,
}

#[async_trait]
impl AccessRuntime for Service {
    async fn describe(&self, _: &cingulate_store::ScopeIdentity) -> Result<ScopeLife, String> {
        Err("not used".into())
    }
    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Transport("not used".into())
    }
    async fn ready_to_stop(&self) -> Result<(), String> {
        let mut told = self.told.lock().unwrap();
        told.push(Instant::now());
        if told.len() > self.refusals {
            Ok(())
        } else {
            Err("timed out".into())
        }
    }
}

fn handler(refusals: usize) -> (Handler, Arc<Service>) {
    let handler = Handler::new(Options {
        sweep_timer: false,
        ..Options::default()
    });
    let service = Arc::new(Service {
        refusals,
        told: Mutex::default(),
    });
    handler.set_access_runtime(service.clone());
    (handler, service)
}

fn told(service: &Service, start: Instant) -> Vec<u64> {
    let told = service.told.lock().unwrap();
    told.iter().map(|at| (*at - start).as_secs()).collect()
}

fn stopping(handler: &Handler) -> bool {
    *handler.inner.stopping.borrow()
}

#[tokio::test(start_paused = true)]
async fn a_wait_doesnt_hold_up_a_restart() {
    let (handler, service) = handler(0);
    for waits in ["consent.await", "consent.watch_pending", "presence.watch"] {
        assert!(handler.count_call(Some(waits)).is_none(), "{waits}");
    }
    let start = Instant::now();
    handler.wind_down(true).await;
    assert_eq!(told(&service, start), [0]);
    assert!(stopping(&handler));
}

#[tokio::test(start_paused = true)]
async fn a_call_that_does_something_finishes_first() {
    for (seconds, expected) in [(3, 3), (60, 25)] {
        let (handler, service) = handler(0);
        let start = Instant::now();
        let call = async {
            let _first = handler.count_call(Some("permissions.revoke"));
            // A body that isn't JSON has no method. It gets its refusal, too.
            drop(handler.count_call(None));
            tokio::time::sleep(Duration::from_secs(seconds)).await;
        };
        tokio::join!(call, async {
            tokio::task::yield_now().await;
            handler.wind_down(true).await;
        });
        assert_eq!(told(&service, start), [expected]);
        assert_eq!(*handler.inner.unfinished_calls.borrow(), 0);
    }
}

/// Otherwise the restart would take the ten minutes that the service allows.
#[tokio::test(start_paused = true)]
async fn the_signal_is_sent_again_until_the_service_has_it() {
    let (handler, service) = handler(2);
    let start = Instant::now();
    tokio::join!(handler.wind_down(true), async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(!stopping(&handler), "calls still arrive");
    });
    assert_eq!(told(&service, start), [0, 1, 2]);
    assert!(stopping(&handler));
}

/// A person can shorten the wait, and an older service never waits for the signal.
#[tokio::test(start_paused = true)]
async fn a_stop_without_more_calls_needs_no_signal() {
    let (first, service) = handler(0);
    let start = Instant::now();
    first.wind_down(false).await;
    assert!(stopping(&first));
    assert!(told(&service, start).is_empty());

    let (second, service) = handler(usize::MAX);
    let start = Instant::now();
    tokio::join!(second.wind_down(true), async {
        tokio::time::sleep(Duration::from_millis(2500)).await;
        second.wind_down(false).await;
    });
    assert_eq!(told(&service, start), [0, 1, 2]);
    assert_eq!((Instant::now() - start).as_millis(), 2500);
}
