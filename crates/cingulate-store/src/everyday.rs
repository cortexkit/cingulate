//! The person's setting whether everyday cards need "Verify it's you".
//!
//! Every open everyday card holds what the setting says (`everyday_check`), and so
//! does every open card with permissions to sign (`tap_signs`). A new
//! setting is written into them in the next transaction, before anything else that
//! transaction does. So no answer counts under the old one, also when a full disk
//! delayed the writing.
use std::sync::atomic::{AtomicBool, Ordering};

use rusqlite::Connection;

use crate::{access, readable, AccessRecord, ConsentStore, ElicitationRecord, Result};

const OPEN_CARDS: &str = "SELECT elicitation_id,record_json FROM elicitation_records \
     WHERE state='pending' AND record_json IS NOT NULL ORDER BY elicitation_id";

/// Asks for the check until somebody says otherwise.
pub(crate) struct Setting {
    check: AtomicBool,
    /// The open cards still have to follow the setting.
    due: AtomicBool,
}

impl Default for Setting {
    fn default() -> Self {
        Self {
            check: AtomicBool::new(true),
            due: AtomicBool::new(false),
        }
    }
}

impl Setting {
    /// Let the open cards follow the setting. Returns whether they had to.
    pub(crate) fn follow(&self, conn: &Connection) -> Result<bool> {
        if !self.due.load(Ordering::Acquire) {
            return Ok(false);
        }
        let check = self.check.load(Ordering::Acquire);
        for mut card in readable::<ElicitationRecord, _>(conn, OPEN_CARDS, [])? {
            if card.follow_everyday_check(check) {
                crate::save(conn, &card)?;
            }
        }
        for mut ask in readable::<AccessRecord, _>(conn, access::OPEN_REQUESTS, [])? {
            if ask.follow_everyday_check(check) {
                access::save(conn, &ask)?;
            }
        }
        Ok(true)
    }

    /// The transaction in which the cards followed is committed.
    pub(crate) fn followed(&self, followed: bool) {
        if followed {
            self.due.store(false, Ordering::Release);
        }
    }
}

impl ConsentStore {
    pub(crate) fn everyday_check(&self) -> bool {
        self.everyday.check.load(Ordering::Acquire)
    }

    /// Say whether everyday cards need "Verify it's you". Call it once after opening
    /// the store, because the open cards still hold the setting from before, and
    /// again whenever the setting changes. It counts even if this returns an error:
    /// the next transaction writes it into the open cards then.
    pub fn set_everyday_check(&self, check: bool) -> Result<()> {
        self.everyday.check.store(check, Ordering::Release);
        self.everyday.due.store(true, Ordering::Release);
        self.transaction(|_| Ok(()))
    }
}
