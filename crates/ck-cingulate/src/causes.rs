//! The causes Approvals publishes and the entries it sends with refusals.

use cingulate_decode::Refusal;
use cingulate_store::StoreTrouble;
use cortexkit_causes::{Cause, Started, StaticCauseDefinition as Definition, StaticCauseList};

const APP_TOO_OLD: Definition = Definition::new(
    "app_too_old",
    "update",
    "The app does not understand this request. Update the app and try again.",
);
const DATABASE_DAMAGED: Definition = Definition::new(
    "database_damaged",
    "disk",
    "The Approvals database is damaged. Follow the Approvals guide to restore it or start with a new one.",
);
const DATABASE_FOREIGN: Definition = Definition::new(
    "database_foreign",
    "disk",
    "The database in the Approvals folder belongs to a different service. Check the Approvals logs before moving or restoring any files.",
);
const DATABASE_IN_USE: Definition = Definition::new(
    "database_in_use",
    "wait",
    "Another program is using the Approvals database. Give it a moment to finish, then try again.",
);
const DATABASE_NEWER: Definition = Definition::new(
    "database_newer",
    "update",
    "A newer version of Approvals changed the database. Install the latest version to use it.",
);
const DATABASE_UNAVAILABLE: Definition = Definition::new(
    "database_unavailable",
    "disk",
    "Approvals could not open or write to its database. If it keeps happening, check the Approvals logs.",
);
const DISK_FULL: Definition = Definition::new(
    "disk_full",
    "disk",
    "There is not enough disk space for the Approvals database. Free up some space.",
);
pub(super) const MODULES_UNKNOWN: Definition = Definition::new(
    "modules_unknown",
    "wait",
    "Approvals could not get the list of services on this computer. Try again in a moment.",
);
const NOT_VERIFIED: Definition = Definition::new(
    "not_verified",
    "permission",
    "The check that it was you did not finish, so no history was deleted. Try again and complete the check.",
);
pub(super) const PERMISSION_TOO_LARGE: Definition = Definition::new(
    "permission_too_large",
    "limit",
    "A permission is too long to be confirmed, or it took the place of too many earlier ones. Remove it and allow it again, with less in it if you can.",
);
const SETTINGS_UNREADABLE: Definition = Definition::new(
    "settings_unreadable",
    "settings",
    "Approvals could not read its settings and will ask you to verify it is you for everyday approvals. Check that the settings file can be read.",
);
pub(super) const TOO_MANY_PERMISSIONS: Definition = Definition::new(
    "too_many_permissions",
    "limit",
    "There are too many permissions to confirm at once. Choose fewer and try again.",
);

pub const LIST: StaticCauseList = StaticCauseList::new(
    crate::MODULE_ID,
    &[
        APP_TOO_OLD,
        DATABASE_DAMAGED,
        DATABASE_FOREIGN,
        DATABASE_IN_USE,
        DATABASE_NEWER,
        DATABASE_UNAVAILABLE,
        DISK_FULL,
        MODULES_UNKNOWN,
        NOT_VERIFIED,
        PERMISSION_TOO_LARGE,
        SETTINGS_UNREADABLE,
        TOO_MANY_PERMISSIONS,
    ],
);

pub(super) fn entry(definition: Definition) -> Cause {
    Cause::new(definition.code, definition.group)
}

pub(super) fn store(trouble: StoreTrouble) -> Cause {
    entry(match trouble {
        StoreTrouble::Damaged => DATABASE_DAMAGED,
        StoreTrouble::Foreign => DATABASE_FOREIGN,
        StoreTrouble::InUse => DATABASE_IN_USE,
        StoreTrouble::Newer => DATABASE_NEWER,
        StoreTrouble::Unavailable => DATABASE_UNAVAILABLE,
        StoreTrouble::Full => DISK_FULL,
    })
}

pub(super) fn missing_client_feature(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(code, message).with_cause(entry(APP_TOO_OLD))
}

pub(super) fn not_verified() -> Cause {
    entry(NOT_VERIFIED).with_started(Started::NO)
}
