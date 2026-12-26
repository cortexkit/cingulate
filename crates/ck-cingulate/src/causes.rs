//! The causes that Approvals publishes, and the entries that it sends with refusals and
//! with the findings of `ck doctor`.

use cingulate_decode::Refusal;
use cingulate_store::StoreTrouble;
use cortexkit_causes::{
    Cause, Started, StaticCauseDefinition as Definition, StaticCauseList, StaticValueSpec as Value,
    ValueType,
};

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
const DATABASE_OPEN_TO_OTHERS: Definition = Definition::new(
    "database_open_to_others",
    "other",
    "Other accounts on this computer can read the folder with the Approvals database. Take that right away from them.",
)
.with_values(&[Value::new("folder", ValueType::Name).optional()]);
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
const NEVER_STARTED: Definition = Definition::new(
    "never_started",
    "not_found",
    "Approvals has not started on this computer yet, so there is nothing to check. There is nothing to do.",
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
const PERMISSIONS_EXPIRED: Definition = Definition::new(
    "permissions_expired",
    "connection",
    "Permissions for other computers expired before they could be sent. Make sure those computers are online, and allow it again when asked.",
)
.with_values(&[Value::new("count", ValueType::Count)]);
const REMOVALS_WAITING: Definition = Definition::new(
    "removals_waiting",
    "connection",
    "Permissions were removed over six days ago, but the service that keeps them has not run since. They end when it runs again. If it was uninstalled, there is nothing to do.",
)
.with_values(&[Value::thing("module", "module"), Value::new("count", ValueType::Count)]);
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
        DATABASE_OPEN_TO_OTHERS,
        DATABASE_UNAVAILABLE,
        DISK_FULL,
        MODULES_UNKNOWN,
        NEVER_STARTED,
        NOT_VERIFIED,
        PERMISSION_TOO_LARGE,
        PERMISSIONS_EXPIRED,
        REMOVALS_WAITING,
        SETTINGS_UNREADABLE,
        TOO_MANY_PERMISSIONS,
    ],
);

pub(super) fn entry(definition: Definition) -> Cause {
    Cause::new(definition.code, definition.group)
}

pub fn store(trouble: StoreTrouble) -> Cause {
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

/// `folder` is left out if it's too long for a sentence or has characters that can't be
/// in one.
pub fn database_open_to_others(folder: Option<&str>) -> Cause {
    let cause = entry(DATABASE_OPEN_TO_OTHERS);
    let Some(folder) = folder else {
        return cause;
    };
    let named = (cause.clone()).with_value("folder", cortexkit_causes::Value::name(folder));
    if named.check().is_ok() {
        named
    } else {
        cause
    }
}

pub fn never_started() -> Cause {
    entry(NEVER_STARTED)
}

pub fn permissions_expired(count: u64) -> Cause {
    entry(PERMISSIONS_EXPIRED).with_value("count", cortexkit_causes::Value::count(count))
}

/// `module` keeps the permissions, and `count` of them wait for it to run.
pub fn removals_waiting(module: &str, count: u64) -> Cause {
    entry(REMOVALS_WAITING)
        .with_value("module", cortexkit_causes::Value::thing(module))
        .with_value("count", cortexkit_causes::Value::count(count))
}
