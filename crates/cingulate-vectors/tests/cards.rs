//! Cards as the apps and the phone see them: filed, listed, answered, watched and ended.
//!
//! The tests are in `tests/cards/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/access.rs"]
mod access;
#[path = "support/answer_history.rs"]
mod answer_history;
#[path = "support/answer_uptime.rs"]
mod answer_uptime;
#[path = "support/awaits_execution.rs"]
mod awaits_execution;
#[path = "support/card_check_setting.rs"]
mod card_check_setting;
#[path = "support/card_pick_layers.rs"]
mod card_pick_layers;
#[path = "support/card_picks.rs"]
mod card_picks;
#[path = "support/card_settled.rs"]
mod card_settled;
#[path = "support/card_text.rs"]
mod card_text;
#[allow(dead_code)]
#[path = "support/card_words.rs"]
mod card_words;
#[path = "support/cerebellum_agent_permission.rs"]
mod cerebellum_agent_permission;
#[path = "support/consent_app_features.rs"]
mod consent_app_features;
#[path = "support/consent_outcomes_refs.rs"]
mod consent_outcomes_refs;
#[path = "support/consent_own_cards.rs"]
mod consent_own_cards;
#[path = "support/consent_phone_settled.rs"]
mod consent_phone_settled;
#[path = "support/consent_sign_in.rs"]
mod consent_sign_in;
#[path = "support/consent_sign_in_v2.rs"]
mod consent_sign_in_v2;
#[path = "support/explanations.rs"]
mod explanations;
#[path = "support/folder_choice.rs"]
mod folder_choice;
#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/no_expiry.rs"]
mod no_expiry;
#[allow(dead_code)]
#[path = "support/option_grant_input.rs"]
mod option_grant_input;
#[path = "support/person_stopped.rs"]
mod person_stopped;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/phone_ordinary_cards.rs"]
mod phone_ordinary_cards;
#[allow(dead_code)]
#[path = "support/sandbox_escape.rs"]
mod sandbox;
#[path = "support/served_time.rs"]
mod served_time;
#[path = "support/session_ended.rs"]
mod session_ended;
mod support;
#[allow(dead_code)]
#[path = "support/transient_preview.rs"]
mod transient_preview;
#[path = "support/transient_preview_once.rs"]
mod transient_preview_once;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;
#[path = "support/whole_corpus.rs"]
mod whole_corpus;
#[path = "support/windows_paths.rs"]
mod windows_paths;

mod cards {
    mod access;
    mod answer_any_device;
    mod answer_history;
    mod answer_uptime;
    mod awaits_execution;
    mod card_check_setting;
    mod card_pick_layers;
    mod card_settled;
    mod card_words;
    mod cerebellum_agent_permission;
    mod consent;
    mod consent_app_features;
    mod consent_card_explanations;
    mod consent_card_picks;
    mod consent_card_text;
    mod consent_outcomes_refs;
    mod consent_own_cards;
    mod consent_phone_settled;
    mod consent_sign_in;
    mod consent_sign_in_v2;
    mod federated_precedence;
    mod folder_choice;
    mod no_expiry;
    mod person_stopped;
    mod phone;
    mod phone_ordinary_cards;
    mod served_time;
    mod session_cards;
    mod session_ended;
    mod tool_permission_outcomes;
    mod transient_preview;
    mod transient_preview_once;
    mod watch_pending;
    mod windows_paths;
}
