//! Cards that ask for a permission, and the installation of automations.
//!
//! The tests are in `tests/grants/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/apple_mail_send_card.rs"]
mod apple_mail_send_card;
#[path = "support/automation_cards.rs"]
mod automation_cards;
#[path = "support/basal_flow_install_cards.rs"]
mod basal_flow_install_cards;
#[allow(dead_code)]
#[path = "support/bot_grants_served.rs"]
mod bot_grants_served;
#[path = "support/claustrum_bot_grants_switch.rs"]
mod claustrum_bot_grants_switch;
#[path = "support/claustrum_grant_subject_names.rs"]
mod claustrum_grant_subject_names;
#[allow(dead_code)]
#[path = "support/permissions_email_scope.rs"]
mod email;
#[allow(dead_code)]
#[path = "support/flow_card_structure.rs"]
mod flow_card_structure;
#[path = "support/flow_decision_phone.rs"]
mod flow_decision_phone;
#[path = "support/flow_entry_statements.rs"]
mod flow_entry_statements;
#[path = "support/flow_install_grants.rs"]
mod flow_install_grants;
#[path = "support/flow_secrets.rs"]
mod flow_secrets;
#[path = "support/gmail_send_card.rs"]
mod gmail_send_card;
#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[path = "support/grant_card_secrets.rs"]
mod grant_card_secrets;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "support/grant_secrets_input.rs"]
mod grant_secrets_input;
#[allow(dead_code)]
#[path = "support/grant_variants.rs"]
mod grant_variants;
#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/mail_send_card.rs"]
mod mail_send_card;
#[path = "support/option_grant.rs"]
mod option_grant;
#[path = "support/option_grant_input.rs"]
mod option_grant_input;
#[path = "support/option_presence.rs"]
mod option_presence;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[allow(dead_code)]
#[path = "support/sandbox_escape.rs"]
mod sandbox;
#[path = "support/secret_use.rs"]
mod secret_use;
#[path = "support/permissions.rs"]
mod served_permissions;
mod support;
#[allow(dead_code)]
#[path = "support/transient_preview.rs"]
mod transient_preview;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;
#[path = "support/whole_corpus.rs"]
mod whole_corpus;

mod grants {
    mod apple_mail_send_card;
    mod automation_cards;
    mod basal_flow_install_cards;
    mod bot_grants_served;
    mod deny_words;
    mod flow_card_structure;
    mod flow_decision_phone;
    mod flow_install_entry_statements;
    mod flow_install_grants;
    mod flow_install_secrets;
    mod gmail_send_card;
    mod grant_card;
    mod grant_card_batch_v2;
    mod grant_card_end;
    mod notice_place;
    mod option_grant;
    mod option_presence;
}
