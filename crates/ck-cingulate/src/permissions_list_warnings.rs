//! Report provider permissions-list failures on transitions, not on every page read.
use std::{collections::HashMap, sync::Mutex};

const NOT_READY_GRACE_MS: i64 = 60_000;

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Cause {
    NotReady,
    MissingOperation,
    Refused(Option<String>),
    Timeout,
    Unreachable,
    MissingGrants,
}

impl Cause {
    pub(super) fn refused(code: String) -> Self {
        // Keep only bounded codes; a module can put arbitrary text in its refusal.
        let safe = (1..=64).contains(&code.len())
            && code
                .bytes()
                .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'));
        Self::Refused(safe.then_some(code))
    }

    fn label(&self) -> &'static str {
        match self {
            Self::NotReady => "not_ready",
            Self::MissingOperation => "missing_operation",
            Self::Refused(_) => "refused",
            Self::Timeout => "timeout",
            Self::Unreachable => "no_route_or_connection",
            Self::MissingGrants => "missing_grants_array",
        }
    }

    fn refusal_code(&self) -> Option<&str> {
        match self {
            Self::Refused(code) => Some(code.as_deref().unwrap_or("unprintable")),
            _ => None,
        }
    }

    pub(super) fn status(&self) -> &'static str {
        match self {
            Self::MissingOperation => "unsupported",
            Self::Refused(Some(code)) if code == "unknown_method" => "unsupported",
            _ => "unreachable",
        }
    }
}

struct Failure {
    cause: Cause,
    since_ms: i64,
    cause_warned: bool,
    outage_warned: bool,
}

#[derive(Default)]
pub(super) struct Warnings(Mutex<HashMap<String, Failure>>);

impl Warnings {
    pub(super) fn observe(&self, module: &str, cause: Option<Cause>, started_ms: i64, now_ms: i64) {
        let mut failures = self.0.lock().expect("permissions list warnings lock");
        let Some(cause) = cause else {
            if failures
                .remove(module)
                .is_some_and(|state| state.outage_warned)
            {
                tracing::info!(module, "provider permissions.list recovered");
            }
            return;
        };
        let state = failures
            .entry(module.to_owned())
            .or_insert_with(|| Failure {
                cause: cause.clone(),
                since_ms: now_ms,
                cause_warned: false,
                outage_warned: false,
            });
        if state.cause != cause {
            state.cause = cause;
            state.since_ms = now_ms;
            state.cause_warned = false;
        }
        // Brief restarts are routine. Only a later read can report persistent unavailability.
        if !state.cause_warned
            && (state.cause != Cause::NotReady
                || now_ms.saturating_sub(state.since_ms) >= NOT_READY_GRACE_MS)
        {
            state.cause_warned = true;
            state.outage_warned = true;
            tracing::warn!(
                module,
                cause = state.cause.label(),
                refusal_code = state.cause.refusal_code(),
                elapsed_ms = now_ms.saturating_sub(started_ms).max(0),
                "provider permissions.list failed"
            );
        }
    }
}
