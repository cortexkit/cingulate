use crate::{secret_program_input, support, whole_corpus};

#[tokio::test]
async fn program_input_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(secret_program_input::CORPUS),
        secret_program_input::generate().await,
    );
}

#[tokio::test]
async fn program_input_keeps_sudo_authority_and_lifecycle() {
    secret_program_input::authority_and_lifecycle().await;
}

#[tokio::test]
async fn program_input_announces_the_capability_and_requires_a_capable_app_for_notices() {
    secret_program_input::advertised_features().await;
}

#[tokio::test]
async fn program_input_history_names_the_computer_of_a_vault_on_its_own() {
    secret_program_input::history_of_a_vault_on_its_own().await;
}
