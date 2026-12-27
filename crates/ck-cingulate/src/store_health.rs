//! What the health report says about the store, and when a failed opening is
//! tried again. Without this, a disk that was full for a minute at the start
//! left Approvals dead until a person restarted it, and a store that failed
//! later still counted as healthy.
use cingulate_store::{Error, StoreTrouble};
use cortexkit_causes::Cause;
use cortexkit_store::StoreError;
use subc_protocol::session::{HealthReport, HealthStatus};

/// Ticks that have to fail in a row before the report says so. One failure can
/// be another program that locked the file for a moment.
const FAILED_TICKS: u32 = 3;
/// How long a process that is being replaced may keep the store.
const HANDOVER_MS: i64 = 10_000;
const FIRST_RETRY_MS: i64 = 50;
const HANDOVER_RETRY_MS: i64 = 1_000;
const LONGEST_RETRY_MS: i64 = 30_000;

#[derive(Default)]
pub(super) struct StoreHealth {
    open: bool,
    /// Why the last opening or tick failed.
    trouble: Option<StoreTrouble>,
    /// The same for an app.
    cause: Option<Cause>,
    /// Another process holds the store, and it may just be ending.
    handover: bool,
    failed_ticks: u32,
    /// A request failed on the store. The next tick writes something then, since
    /// a tick without due work would pass even on a full disk.
    check: bool,
}

impl StoreHealth {
    pub(super) fn is_open(&self) -> bool {
        self.open
    }

    /// Why the store can't be used. Before the first try to open it, nobody knows more
    /// than that it isn't there.
    pub(super) fn cause(&self) -> Cause {
        self.cause
            .clone()
            .unwrap_or_else(|| StoreError::Backend("not opened yet".into()).cause(crate::MODULE_ID))
    }

    /// Whether the store isn't open yet, but can be in a moment.
    pub(super) fn may_still_open(&self) -> bool {
        !self.open && self.trouble.is_none_or(StoreTrouble::may_pass)
    }

    pub(super) fn is_damaged(&self) -> bool {
        self.trouble == Some(StoreTrouble::Damaged)
    }

    pub(super) fn opened(&mut self) {
        *self = Self {
            open: true,
            ..Self::default()
        };
    }

    /// Returns whether this is news: the first failure, or one for another reason.
    pub(super) fn open_failed(&mut self, error: &Error, handover: bool) -> bool {
        let trouble = error.trouble();
        let news = self.trouble != Some(trouble) || self.handover != handover;
        *self = Self {
            trouble: Some(trouble),
            cause: Some(error.cause(crate::MODULE_ID)),
            handover,
            ..Self::default()
        };
        news
    }

    /// An operation failed; the next tick finds out whether the store still does.
    pub(super) fn suspect(&mut self) {
        self.check = true;
    }

    pub(super) fn take_check(&mut self) -> bool {
        std::mem::take(&mut self.check)
    }

    pub(super) fn failed_with(&mut self, error: &Error) {
        if self.open {
            self.trouble = Some(error.trouble());
            self.cause = Some(error.cause(crate::MODULE_ID));
        }
    }

    pub(super) fn tick_failed(&mut self) {
        self.failed_ticks = self.failed_ticks.saturating_add(1);
        self.check = true;
    }

    pub(super) fn tick_passed(&mut self) {
        if self.open {
            self.failed_ticks = 0;
            self.trouble = None;
            self.cause = None;
        }
    }

    fn status(&self) -> HealthStatus {
        match self.open {
            true if self.failed_ticks < FAILED_TICKS => HealthStatus::Ok,
            false if !self.handover => HealthStatus::Failing,
            _ => HealthStatus::Degraded,
        }
    }

    /// The reasons behind the report, for an app.
    pub(super) fn causes(&self) -> Vec<Cause> {
        match &self.cause {
            Some(cause) if self.status() != HealthStatus::Ok => {
                crate::causes::store(cause.clone()).into_vec()
            }
            _ => vec![],
        }
    }

    pub(super) fn report(&self) -> HealthReport {
        let status = self.status();
        let trouble = self.trouble.filter(|_| status != HealthStatus::Ok);
        HealthReport {
            status,
            detail: trouble.map(|trouble| {
                format!(
                    "{}: {}; {}",
                    if self.open {
                        "consent store fails"
                    } else {
                        "consent store is not open"
                    },
                    trouble.code(),
                    if trouble.may_pass() {
                        "Approvals tries again by itself"
                    } else {
                        "a person has to repair this"
                    }
                )
            }),
            metrics: None,
            summary: trouble.map(|trouble| summary(trouble, self.open).into()),
        }
    }
}

/// The wait before each next try to open the store.
pub(super) struct Retry {
    next_ms: i64,
    waited_ms: i64,
}

impl Retry {
    pub(super) fn new() -> Self {
        Self {
            next_ms: FIRST_RETRY_MS,
            waited_ms: 0,
        }
    }

    /// Counts the waits instead of comparing clock times, so that a computer that
    /// slept meanwhile, or a clock that jumped, doesn't use up the handover.
    pub(super) fn in_handover(&self) -> bool {
        self.waited_ms < HANDOVER_MS
    }

    pub(super) fn wait_ms(&mut self) -> i64 {
        let wait = self.next_ms;
        self.waited_ms += wait;
        let longest = if self.in_handover() {
            HANDOVER_RETRY_MS
        } else {
            LONGEST_RETRY_MS
        };
        self.next_ms = (wait * 2).min(longest);
        wait
    }
}

/// One plain sentence or two for a person. The service shows at most 200
/// characters, and a command only at the very end.
fn summary(trouble: StoreTrouble, open: bool) -> &'static str {
    match (trouble, open) {
        (StoreTrouble::Damaged, _) => "Approvals' database is damaged, so nothing can be approved. The Approvals page in CortexKit's guide says how to start with a new one. Your permissions stay.",
        (StoreTrouble::Newer, _) => "A newer version of Approvals changed the database, so this one can't use it. Install the newest release with `ck upgrade`",
        (StoreTrouble::Foreign, _) => "The database in Approvals' place belongs to another module, so Approvals doesn't use it. To see which one, run `ck module logs cingulate`",
        (StoreTrouble::Full, false) => "The disk is full, so Approvals can't open its database. Free some space, and Approvals continues by itself.",
        (StoreTrouble::Full, true) => "The disk is full, so cards can't be filed or answered. Free some space, and Approvals continues by itself.",
        (StoreTrouble::InUse, false) => "Another program is using Approvals' database, so cards can't be filed or answered. Approvals tries again by itself.",
        (StoreTrouble::Unavailable, false) => "Approvals can't open its database and tries again by itself. If this doesn't go away, look for the reason with `ck module logs cingulate`",
        (StoreTrouble::InUse | StoreTrouble::Unavailable, true) => "Approvals can't save cards or answers and tries again by itself. If this doesn't go away, look for the reason with `ck module logs cingulate`",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [StoreTrouble; 6] = [
        StoreTrouble::InUse,
        StoreTrouble::Full,
        StoreTrouble::Damaged,
        StoreTrouble::Newer,
        StoreTrouble::Foreign,
        StoreTrouble::Unavailable,
    ];

    #[test]
    fn the_service_shows_every_summary() {
        for trouble in ALL {
            for open in [false, true] {
                let text = summary(trouble, open);
                let limit = subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;
                assert!(text.chars().count() <= limit, "{text}");
                assert!(!text.contains(['{', '[', '\n']), "{text}");
                if let Some((_, command)) = text.split_once('`') {
                    let command = command.strip_suffix('`').expect("command at the end");
                    assert!(command.starts_with("ck ") && !command.contains('`'));
                }
                assert_eq!(text.contains("by itself"), trouble.may_pass(), "{text}");
            }
        }
    }

    #[test]
    fn an_opening_is_tried_every_30_seconds_in_the_end() {
        let mut retry = Retry::new();
        let waits: Vec<_> = (0..25).map(|_| retry.wait_ms()).collect();
        assert_eq!(&waits[..6], [50, 100, 200, 400, 800, 1000]);
        assert_eq!(waits[24], 30_000);
        assert!(!retry.in_handover());
    }
}
