//! Whether somebody will still say what became of a yes.
//!
//! An app says "Waiting for the Fonso to act on it" after a yes. Most services never
//! report, so on their cards that sentence would never end.
use crate::{ElicitationRecord, State};

/// A report can get lost or come much later, so nobody is told to wait longer than this.
const REPORT_WITHIN_MS: i64 = 30 * 60 * 1000;

impl ElicitationRecord {
    /// Until when a report is to be expected: the person allowed something, the service
    /// that asked reports on this kind of card, and it hasn't yet.
    pub fn awaits_execution_until(&self) -> Option<i64> {
        let choice = self.answered_choice_id.as_deref()?;
        let allowed = (self.request.options.iter())
            .any(|option| option.id == choice && option.effect == "grant");
        // Who reports what became of a yes, whatever it was, and on which cards.
        let reports = match (self.requester.as_str(), self.request.kind.as_str()) {
            ("reserved:aft", "sandbox_escape") => choice == "run_once",
            ("reserved:cerebellum", "consent") => true,
            // Not on calls from another computer.
            ("reserved:plexus", "consent") => self.subject.federated.is_none(),
            _ => false,
        };
        (self.state == State::Answered && self.execution.is_none() && allowed && reports)
            .then(|| self.answered_at_ms.unwrap_or(self.created_at_ms) + REPORT_WITHIN_MS)
    }
}
