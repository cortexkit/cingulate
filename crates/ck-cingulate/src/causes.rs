//! The causes that Approvals publishes, and the entries that it sends with refusals and
//! with the findings of `ck doctor`. The phrases of its cards stand in the same list.

mod phrases;

use cingulate_decode::Refusal;
use cortexkit_causes::{
    Cause, CauseList, Causes, Started, StaticCauseDefinition as Definition, StaticCauseList,
    StaticValueSpec as Value, ValueType,
};

use phrases::PHRASES;

const APP_TOO_OLD: Definition = Definition::new(
    "app_too_old",
    "update",
    "The app does not understand this request. Update the app and try again.",
);
const APPROVALS_UNAVAILABLE: Definition = Definition::new(
    "approvals_unavailable",
    "disk",
    "Approvals cannot use its database, so nothing can be approved. The entry behind it says why, and what helps.",
);
const DATABASE_OPEN_TO_OTHERS: Definition = Definition::new(
    "database_open_to_others",
    "other",
    "Other accounts on this computer can read the folder with the Approvals database. Take that right away from them.",
)
.with_values(&[Value::new("folder", ValueType::Name).optional()]);
pub(super) const MODULES_UNKNOWN: Definition = Definition::new(
    "modules_unknown",
    "wait",
    "Approvals could not get the list of services on this computer. Try again in a moment.",
);
const NEVER_STARTED: Definition = Definition::new(
    "never_started",
    "other",
    "Approvals has not started on this computer yet, so there is nothing to check. There is nothing to do.",
);
const NOT_VERIFIED: Definition = Definition::new(
    "not_verified",
    "permission",
    "The check that it was you did not finish, so nothing was changed. Try again and complete the check.",
);
pub(super) const PERMISSION_TOO_LARGE: Definition = Definition::new(
    "permission_too_large",
    "limit",
    "A permission is too long to be confirmed, or it took the place of too many earlier ones. Revoke it and allow it again, with less in it if you can.",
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
    "A module has not confirmed for more than six days that permissions were revoked, so it may still use them. Start it, or restart it if it runs. If it was uninstalled, there is nothing to do.",
)
.with_values(&[Value::thing("module", "module"), Value::new("count", ValueType::Count)]);
pub(super) const SETTINGS_UNREADABLE: Definition = Definition::new(
    "settings_unreadable",
    "settings",
    "Approvals could not read its settings and will ask you to verify it is you for everyday approvals. Check that the settings file can be read.",
);
pub(super) const TOO_MANY_PERMISSIONS: Definition = Definition::new(
    "too_many_permissions",
    "limit",
    "There are too many permissions to confirm at once. Choose fewer and try again.",
);

const LIST: StaticCauseList = StaticCauseList::new(
    crate::MODULE_ID,
    &[
        APP_TOO_OLD,
        APPROVALS_UNAVAILABLE,
        DATABASE_OPEN_TO_OTHERS,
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

/// What Approvals publishes: its causes and the phrases of its own cards.
pub fn list() -> CauseList {
    LIST.to_list_with_phrases(PHRASES)
}

pub(super) fn entry(definition: Definition) -> Cause {
    Cause::new(definition.code, definition.group)
}

/// A call that failed on Approvals' own database: first what that means for the person,
/// then `reason`, which comes from the shared library's list.
pub(super) fn store(reason: Cause) -> Causes {
    Causes::from(reason).passed_on(entry(APPROVALS_UNAVAILABLE), "cortexkit-store")
}

pub(super) fn missing_client_feature(code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal::new(code, message).with_causes(entry(APP_TOO_OLD))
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
