//! Ending a restart's wait early.
//!
//! Before the service restarts a module, for example for an update, it lets the
//! module's open calls finish. A `consent.await` stays open for as long as its card
//! does, so with one open card every restart would take the whole time allowed. With
//! `accepting-drain/v1` the module says itself when only such waits are left. The
//! service then ends them, and their callers wait again after the restart.

use std::time::Duration;

use tokio::sync::watch;

use crate::{request_pools, Handler};

pub(crate) const CAPABILITY: &str = "accepting-drain/v1";

/// The longest time for calls that do something, such as removing a permission at
/// another module, or a person who is just verifying who they are. The service adds five
/// seconds, so with a call that never ends a restart still takes half a minute.
const FINISH_LIMIT: Duration = Duration::from_secs(25);

const RETRY: Duration = Duration::from_secs(1);

/// A call that a restart should let finish. Counts until it's dropped.
pub(crate) struct Unfinished<'a>(&'a watch::Sender<usize>);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|calls| *calls -= 1);
    }
}

impl Handler {
    /// Count a call until the returned value is dropped. A call that only waits isn't
    /// counted.
    pub(crate) fn count_call(&self, method: Option<&str>) -> Option<Unfinished<'_>> {
        if method.and_then(request_pools::long_held).is_some() {
            return None;
        }
        let calls = &self.inner.unfinished_calls;
        calls.send_modify(|calls| *calls += 1);
        Some(Unfinished(calls))
    }

    /// The service has begun to stop this module. If it is still `accepting` calls, it
    /// waits for the ready-to-stop signal, for up to ten minutes. So the signal must
    /// always be sent, also when nothing is open.
    pub(crate) async fn wind_down(&self, accepting: bool) {
        if accepting {
            let mut calls = self.inner.unfinished_calls.subscribe();
            let finished = calls.wait_for(|calls| *calls == 0);
            let _ = tokio::time::timeout(FINISH_LIMIT, finished).await;
            // Watches go on until the service has the signal. Before that, calls still
            // arrive, and an app without a watch would miss new cards.
            let mut stopping = self.inner.stopping.subscribe();
            while !*stopping.borrow_and_update() {
                let Err(error) = self.access_runtime().ready_to_stop().await else {
                    break;
                };
                tracing::debug!(%error, "ready-to-stop signal not delivered; will retry");
                tokio::select! {
                    _ = tokio::time::sleep(RETRY) => {},
                    _ = stopping.changed() => {},
                }
            }
        }
        self.stop_watches();
    }
}

#[cfg(test)]
#[path = "winding_down/tests.rs"]
mod tests;
