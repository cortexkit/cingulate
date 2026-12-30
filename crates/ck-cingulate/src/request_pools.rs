//! Which requests may hold a handler slot for a long time.
//!
//! The library gives every request one of 64 slots until its handler returns.
//! A call that waits for a person or for changes keeps its slot for minutes, so
//! enough of them would leave none for the answer they wait for. They get slots
//! of their own; when those are taken, further waits queue.

use std::borrow::Cow;

use cingulate_decode::Refusal;
use serde::Deserialize;
use subc_client_rs::{RequestClass, RequestPools};

use crate::WATCH_PENDING;

const LONG_HELD_SLOTS: usize = 512;

/// The largest body the classifier reads. It runs on the task that reads the
/// connection, so its work must not grow with a large card.
const CLASSIFIED_BYTES: usize = 64 * 1024;

pub(crate) fn pools() -> RequestPools {
    RequestPools::new().with_long_held(LONG_HELD_SLOTS, classify)
}

/// The request's method, read the way the handler reads it.
pub(crate) fn method(body: &[u8]) -> Option<Cow<'_, str>> {
    #[derive(Deserialize)]
    struct Request<'a> {
        #[serde(borrow)]
        method: Cow<'a, str>,
    }
    serde_json::from_slice::<Request>(body)
        .ok()
        .map(|request| request.method)
}

/// Refuse a call that waits but was too large to classify, because it holds one
/// of the slots for short requests. Such a call has no use for that much text.
pub(crate) fn refuse_unclassified_wait(method: Option<&str>, bytes: usize) -> Option<Refusal> {
    (bytes > CLASSIFIED_BYTES && method.and_then(long_held).is_some()).then(|| {
        Refusal::new(
            "elicitation_request_too_large",
            "a request that waits is limited to 65536 bytes",
        )
    })
}

pub(crate) fn long_held(method: &str) -> Option<&'static str> {
    ["consent.await", WATCH_PENDING, "presence.watch"]
        .into_iter()
        .find(|waits| *waits == method)
}

fn classify(body: &[u8]) -> RequestClass {
    if body.len() > CLASSIFIED_BYTES {
        return RequestClass::default_pool();
    }
    match method(body).as_deref().and_then(long_held) {
        Some(op) => RequestClass::long_held().with_op(op),
        None => RequestClass::default_pool(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_client_rs::RequestPool;

    #[test]
    fn a_wait_is_recognized_in_every_spelling_the_handler_accepts() {
        for op in ["consent.await", "consent.watch_pending", "presence.watch"] {
            let escaped = op.replace('.', "\\u002e");
            for body in [
                format!(r#"{{"method":"{op}","params":{{}}}}"#),
                format!(r#"{{"params":{{"method":"consent.get"}},"method":"{op}"}}"#),
                format!("\n\t{{ \"method\" :\r\n \"{op}\" }} "),
                format!(r#"{{"method":"{escaped}"}}"#),
            ] {
                let class = classify(body.as_bytes());
                assert_eq!(class.pool, RequestPool::LongHeld, "{body}");
                assert_eq!(class.op, Some(op));
            }
        }
    }

    #[test]
    fn everything_else_keeps_the_shared_slots() {
        for body in [
            r#"{"method":"consent.answer","params":{"method":"consent.await"}}"#,
            r#"{"method":"consent.list_pending"}"#,
            r#"{"method":"permissions.revoke"}"#,
            r#"{"method":"consent.await","method":"consent.await"}"#,
            r#"{"method":["consent.await"]}"#,
            "consent.await",
            "",
        ] {
            assert_eq!(
                classify(body.as_bytes()).pool,
                RequestPool::Default,
                "{body}"
            );
        }
    }

    #[test]
    fn a_wait_too_large_to_classify_is_refused_instead_of_holding_a_shared_slot() {
        let body = |padding: usize| {
            format!(
                r#"{{"method":"consent.await","params":"{}"}}"#,
                "x".repeat(padding)
            )
        };
        let overhead = body(0).len();
        for (bytes, refused) in [(CLASSIFIED_BYTES, false), (CLASSIFIED_BYTES + 1, true)] {
            let body = body(bytes - overhead);
            assert_eq!(body.len(), bytes);
            let method = method(body.as_bytes());
            assert_eq!(
                classify(body.as_bytes()).pool == RequestPool::Default,
                refused
            );
            assert_eq!(
                refuse_unclassified_wait(method.as_deref(), body.len()).is_some(),
                refused
            );
        }
        assert!(refuse_unclassified_wait(Some("consent.request"), usize::MAX).is_none());
    }
}
