//! The Permissions page: its list, removals and signatures.
//!
//! The tests are in `tests/permissions_page/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/permissions_catalog_state.rs"]
mod catalog_state;
#[path = "support/causes.rs"]
mod causes;
#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_email_scope.rs"]
mod email;
#[path = "support/permissions_entry_row.rs"]
mod entry_row;
#[path = "support/permissions_fleet.rs"]
mod fleet;
#[path = "support/permissions_installed_module.rs"]
mod installed_module;
#[path = "support/permissions_last_read.rs"]
mod last_read;
#[path = "support/permissions_linked_rows.rs"]
mod linked_rows;
#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/permissions_no_bus.rs"]
mod no_bus;
#[path = "support/permissions_incomplete.rs"]
mod permissions_incomplete;
#[path = "support/permissions_sign.rs"]
mod permissions_sign;
#[path = "support/permissions_save_unconfirmed.rs"]
mod save_unconfirmed;
#[path = "support/permissions.rs"]
mod served_permissions;
mod support;
#[path = "support/whole_corpus.rs"]
mod whole_corpus;

mod permissions_page {
    mod causes;
    mod claustrum_fleet_revoke;
    mod permissions;
    mod permissions_catalog_state;
    mod permissions_deny_revoke;
    mod permissions_email_scope;
    mod permissions_entry_row;
    mod permissions_fleet;
    mod permissions_fleet_status;
    mod permissions_history;
    mod permissions_incomplete;
    mod permissions_installed_module;
    mod permissions_last_read;
    mod permissions_linked_rows;
    mod permissions_no_bus;
    mod permissions_revoke_all;
    mod permissions_save_unconfirmed;
    mod permissions_secret_fleet;
    mod permissions_sign;
}
