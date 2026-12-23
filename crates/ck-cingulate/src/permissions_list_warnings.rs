//! Report provider permissions-list failures on transitions, not on every page read.
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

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
pub(super) struct Warnings {
    failures: Mutex<HashMap<String, Failure>>,
    invalid_incomplete: Mutex<HashSet<String>>,
}

impl Warnings {
    /// Absent or `false` means a complete read; `true` means incomplete. Any other
    /// value also means incomplete, warns once per module until a valid value
    /// arrives, and is never logged itself.
    pub(super) fn incomplete(&self, module: &str, reply: &Value) -> bool {
        let parsed = match reply.get("incomplete") {
            None | Some(Value::Bool(false)) => Ok(false),
            Some(Value::Bool(true)) => Ok(true),
            Some(_) => Err(()),
        };
        let mut warned = self
            .invalid_incomplete
            .lock()
            .expect("incomplete flag warnings lock");
        match parsed {
            Ok(incomplete) => {
                warned.remove(module);
                incomplete
            }
            Err(()) => {
                if warned.insert(module.to_owned()) {
                    tracing::warn!(
                        module,
                        cause = "incomplete_not_bool",
                        "provider permissions.list incomplete flag is not a boolean"
                    );
                }
                true
            }
        }
    }

    pub(super) fn observe(&self, module: &str, cause: Option<Cause>, started_ms: i64, now_ms: i64) {
        let mut failures = self
            .failures
            .lock()
            .expect("permissions list warnings lock");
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{io::Write, sync::Arc};

    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn invalid_incomplete_warns_once_per_module_until_that_module_recovers() {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let warnings = Warnings::default();
            for _ in 0..3 {
                assert!(warnings.incomplete("a", &json!({"incomplete":"yes"})));
            }
            assert!(warnings.incomplete("b", &json!({"incomplete":1})));
            assert!(warnings.incomplete("a", &json!({"incomplete":true})));
            assert!(warnings.incomplete("b", &json!({"incomplete":2})));
            assert!(warnings.incomplete("a", &json!({"incomplete":"again"})));
            assert!(!warnings.incomplete("b", &json!({})));
            assert!(!warnings.incomplete("a", &json!({"incomplete":false})));
            assert!(warnings.incomplete("b", &json!({"incomplete":"later"})));
        });
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{text}");
        assert!(lines[0].contains("module=\"a\""), "{text}");
        assert!(lines[1].contains("module=\"b\""), "{text}");
        assert!(lines[2].contains("module=\"a\""), "{text}");
        assert!(lines[3].contains("module=\"b\""), "{text}");
        assert!(
            !text.contains("yes") && !text.contains("again") && !text.contains("later"),
            "{text}"
        );
    }
}
