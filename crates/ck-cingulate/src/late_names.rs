//! Agent names that can't be read when an app asks for an open card.
//!
//! After a start of the computer, an app reads the open cards before the service that
//! knows the agents' names is ready, so a card shows no name. Nothing changes on the
//! card when the name can be read later, and its watch would stay silent until the
//! person opens the list again. So these names are looked up again for about nine
//! minutes, and the first one found lets every open watch ask its app to read the list.
//! A name that was read once stays on the card while that service is away.

use std::collections::{BTreeMap, BTreeSet};

use super::{name_deadline, Handler};

const FIRST_PAUSE_MS: i64 = 5_000;
const LONGEST_PAUSE_MS: i64 = 60_000;
const TRIES: u32 = 12;

/// Agents to remember. An agent without a name stays here after the last try, so that
/// reading its card again doesn't start over.
const CAPACITY: usize = 256;

#[derive(Default)]
pub(super) struct LateNames {
    known: BTreeMap<String, String>,
    missing: BTreeMap<String, Retry>,
}

struct Retry {
    at_ms: i64,
    tries: u32,
}

impl Handler {
    /// Add the last known name for each agent that has none in `names`.
    pub(super) fn complete_names(
        &self,
        asked: BTreeSet<String>,
        mut names: BTreeMap<String, String>,
    ) -> BTreeMap<String, String> {
        let mut late = self.inner.late_names.lock().expect("late names lock");
        for id in asked {
            if let Some(name) = names.get(&id) {
                late.missing.remove(&id);
                if late.known.len() < CAPACITY || late.known.contains_key(&id) {
                    late.known.insert(id, name.clone());
                }
            } else if let Some(name) = late.known.get(&id) {
                names.insert(id, name.clone());
            } else if late.missing.len() < CAPACITY && !late.missing.contains_key(&id) {
                let at_ms = self.inner.options.clock.now_ms() + FIRST_PAUSE_MS;
                late.missing.insert(id, Retry { at_ms, tries: 0 });
            }
        }
        names
    }

    pub(super) async fn look_for_late_names(&self) {
        let now = self.inner.options.clock.now_ms();
        let due: BTreeSet<String> = {
            let mut late = self.inner.late_names.lock().expect("late names lock");
            late.missing
                .iter_mut()
                .filter(|(_, retry)| {
                    retry.tries < TRIES && !cingulate_store::retry_waits(retry.at_ms, now)
                })
                .map(|(id, retry)| {
                    retry.tries += 1;
                    let pause = (FIRST_PAUSE_MS << retry.tries.min(4)).min(LONGEST_PAUSE_MS);
                    retry.at_ms = now + pause;
                    id.clone()
                })
                .collect()
        };
        if !due.is_empty() && !self.agent_names(due, name_deadline()).await.is_empty() {
            self.inner.names_found.send_replace(());
        }
    }
}
