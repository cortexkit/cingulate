//! The use of saved keys and the statements of the Credential Vault.
//!
//! The tests are in `tests/secrets/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/config_plan.rs"]
mod config_plan;
#[allow(dead_code)]
#[path = "support/desktop_answers_requester.rs"]
mod desktop_answers_requester;
#[path = "support/flow_secrets.rs"]
mod flow_secrets;
#[path = "support/forwarded_secrets.rs"]
mod forwarded_secrets;
#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[path = "support/grant_hour.rs"]
mod grant_hour;
#[allow(dead_code)]
#[path = "support/grant_secrets_input.rs"]
mod grant_secrets_input;
#[allow(dead_code)]
#[path = "support/grant_variants.rs"]
mod grant_variants;
#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/local_secret_cards.rs"]
mod local_secret_cards;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/recovery_transfer.rs"]
mod recovery_transfer;
#[path = "support/recovery_transfer_served.rs"]
mod recovery_transfer_served;
#[path = "support/secret_hour.rs"]
mod secret_hour;
#[path = "support/secret_program_input.rs"]
mod secret_program_input;
#[path = "support/secret_rule_port.rs"]
mod secret_rule_port;
#[path = "support/secret_sign_in.rs"]
mod secret_sign_in;
#[path = "support/secret_use.rs"]
mod secret_use;
#[path = "support/secret_use_envelope.rs"]
mod secret_use_envelope;
#[path = "support/vault_recovery_passkey_served.rs"]
mod served;
mod support;
#[path = "support/vault_late_answers.rs"]
mod vault_late_answers;
#[path = "support/vault_recovery_transfer_statements.rs"]
mod vault_recovery_transfer_statements;
#[path = "support/vault_statements.rs"]
mod vault_statements;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;
#[path = "support/whole_corpus.rs"]
mod whole_corpus;

mod secrets {
    mod desktop_answers_requester;
    mod desktop_paired_vault_cards;
    mod desktop_trust_required;
    mod desktop_vault_cards;
    mod forwarded_secrets;
    mod grant_hour;
    mod local_secret_cards;
    mod local_secret_use;
    mod multi_host_secrets;
    mod recovery_transfer;
    mod recovery_transfer_local_yes;
    mod secret_card_day;
    mod secret_fleet_readers;
    mod secret_hour;
    mod secret_program_input;
    mod secret_rule_port;
    mod secret_sign_in;
    mod secret_use;
    mod secret_use_envelope;
    mod vault_access;
    mod vault_late_answers;
    mod vault_recovery_passkey;
    mod vault_recovery_transfer_statements;
    mod vault_statements;
}
