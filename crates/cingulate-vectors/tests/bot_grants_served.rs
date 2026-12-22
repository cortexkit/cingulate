#[allow(dead_code)]
#[path = "support/bot_grants_served.rs"]
mod bot_grants_served;
#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::fs;

#[tokio::test]
async fn bot_grants_served_cases_match_live_handler() {
    let root = support::corpus(bot_grants_served::CORPUS);
    let generated = bot_grants_served::generate_cases().await;
    let mut bytes = serde_json::to_vec_pretty(&generated).unwrap();
    bytes.push(b'\n');
    assert_eq!(fs::read(root.join("cases.json")).unwrap(), bytes);
}

#[tokio::test]
async fn named_cards_match_live_handler() {
    let generated = bot_grants_served::named_cards().await;
    let mut bytes = serde_json::to_vec_pretty(&generated).unwrap();
    bytes.push(b'\n');
    let path = support::corpus(bot_grants_served::CORPUS).join("named-cards.json");
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[tokio::test]
async fn bot_grants_served_permissions_match_live_handler() {
    let root = support::corpus(bot_grants_served::CORPUS);
    for (name, actual) in bot_grants_served::permissions_cases().await {
        let path = root.join(format!("{name}.json"));
        let bytes = fs::read(&path).unwrap_or_else(|error| panic!("{name}: {error}"));
        let expected: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}
