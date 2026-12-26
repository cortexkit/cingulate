//! Everyday cards under the person's setting `card_check`.

use super::*;
use subc_protocol::peer::RouteBindPeer;

const DEVICE: &str = "11111111111111111111111111111111";

fn phone() -> Stamp {
    let bind = RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(format!("fed-phone:{DEVICE}"), "session"),
    )
    .with_principal(Principal::Reserved {
        module_id: "callosum".into(),
    })
    .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())));
    Stamp::from_bind(&bind)
}

fn everyday() -> Value {
    let mut filing = body();
    filing["everyday"] = json!(true);
    filing
}

/// Deliver the setting as the daemon does.
pub(super) async fn set(handler: &Handler, value: &str) {
    let sources = [("/card_check".to_owned(), Layer::User)].into();
    let effective = json!({"card_check": value});
    let view = ConfigView::new(1, effective, sources, vec![], ConfigStatus::Unstamped);
    handler.config_apply(view).await.unwrap();
}

impl Fixture {
    async fn set_card_check(&self, value: &str) {
        set(&self.handler, value).await;
    }

    async fn phone_card(&self, id: &str) -> Value {
        let params = json!({"elicitationId": id});
        ok(&self.handler, &phone(), "consent.get", params).await
    }

    async fn phone_answer(&self, id: &str, choice: &str, checked: bool) -> Value {
        let mut params = json!({"elicitationId": id, "choiceId": choice});
        if checked {
            params["userPresence"] = json!("verified");
        }
        ok(&self.handler, &phone(), "consent.answer", params).await
    }
}

#[tokio::test]
async fn an_everyday_card_needs_what_the_setting_says() {
    let f = Fixture::open(None).await;
    let id = f.request(&direct(), everyday()).await;
    assert_eq!(f.phone_card(&id).await["requirePresence"], true);
    f.set_card_check("tap").await;
    let card = f.phone_card(&id).await;
    assert!(card.get("requirePresence").is_none() && card.get("everyday").is_none());
    let tapped = f.phone_answer(&id, "allow_once", false).await;
    assert_eq!(tapped["ok"], true);
    let read = f.get(&id).await;
    assert_eq!(read["everyday"], true);
    assert!(read.get("presence").is_none() && read.get("require_presence").is_none());

    f.set_card_check("tap_and_check").await;
    let id = f.request(&direct(), everyday()).await;
    let refused = f.phone_answer(&id, "allow_once", false).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    assert_eq!(refused["elicitation"]["state"], "pending");
    assert_eq!(refused["elicitation"]["requirePresence"], true);
    let checked = f.phone_answer(&id, "allow_once", true).await;
    assert_eq!(checked["elicitation"]["presence"], "verified");
    let read = f.get(&id).await;
    assert_eq!(read["presence"], "verified");
    assert!(read.get("require_presence").is_none());
}

#[tokio::test]
async fn a_card_that_is_not_everyday_ignores_the_setting() {
    let f = Fixture::open(None).await;
    let mut not_everyday = body();
    not_everyday["everyday"] = json!(false);
    for filing in [body(), not_everyday] {
        for setting in ["tap", "tap_and_check"] {
            f.set_card_check(setting).await;
            let id = f.request(&direct(), filing.clone()).await;
            assert!(f.phone_card(&id).await.get("requirePresence").is_none());
            let tapped = f.phone_answer(&id, "allow_once", false).await;
            assert_eq!(tapped["ok"], true, "{setting}");
            assert!(tapped["elicitation"].get("presence").is_none());
        }
    }
}

#[tokio::test]
async fn a_yes_to_sending_private_content_follows_the_setting_only_on_everyday_cards() {
    let f = Fixture::open(None).await;
    for (recorded, everyday, choices) in [
        (
            include_str!("../fixtures/service-private-content-v1/private-content-card.json"),
            false,
            ["allow_run", "allow_24h"].as_slice(),
        ),
        (
            include_str!(
                "../fixtures/service-private-content-v1/private-content-card-project.json"
            ),
            false,
            &["allow_run", "allow_24h", "allow_always"],
        ),
        (
            include_str!(
                "../fixtures/service-private-content-v1/private-content-card-everyday.json"
            ),
            true,
            &["allow_run", "allow_24h"],
        ),
        (
            include_str!(
                "../fixtures/service-private-content-v1/private-content-card-project-everyday.json"
            ),
            true,
            &["allow_run", "allow_24h", "allow_always"],
        ),
    ] {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        assert_eq!(recorded["method"], "consent.request");
        let filing = &recorded["params"];
        let offered = filing["options"].as_array().unwrap();
        assert_eq!(offered.len(), choices.len() + 1);
        for choice in choices {
            for setting in ["tap", "tap_and_check"] {
                let needs_check = everyday && setting == "tap_and_check";
                f.set_card_check(setting).await;
                let id = f.request(&direct(), filing.clone()).await;
                let card = f.phone_card(&id).await;
                assert_eq!(card["requirePresence"] == true, needs_check);
                let tapped = f.phone_answer(&id, choice, false).await;
                if needs_check {
                    assert_eq!(tapped["code"], "elicitation_presence_required");
                    assert_eq!(f.phone_answer(&id, choice, true).await["ok"], true);
                } else {
                    assert_eq!(tapped["ok"], true, "{choice}: {setting}");
                }
                let read = f.get(&id).await;
                assert_eq!(read["answered_choice_id"], *choice);
                assert_eq!(read["presence"] == "verified", needs_check);

                // A no needs no check.
                let id = f.request(&direct(), filing.clone()).await;
                assert_eq!(f.phone_answer(&id, "deny", false).await["ok"], true);
            }
        }
    }
}

#[tokio::test]
async fn a_check_that_the_filing_asks_for_is_needed_under_every_setting() {
    let f = Fixture::open(None).await;
    let mut filing = everyday();
    filing["require_presence"] = json!(true);
    for setting in ["tap", "tap_and_check"] {
        f.set_card_check(setting).await;
        let id = f.request(&direct(), filing.clone()).await;
        assert_eq!(f.phone_card(&id).await["requirePresence"], true);
        let tapped = f.phone_answer(&id, "allow_once", false).await;
        assert_eq!(tapped["code"], "elicitation_presence_required", "{setting}");
        let checked = f.phone_answer(&id, "allow_once", true).await;
        assert_eq!(checked["elicitation"]["presence"], "verified");
    }
}

#[tokio::test]
async fn open_cards_change_with_the_setting() {
    let f = Fixture::open(None).await;
    f.set_card_check("tap").await;
    let id = f.request(&direct(), everyday()).await;
    let other = f.request(&direct(), body()).await;
    let list = || async { ok(&f.handler, &phone(), "consent.list_pending", json!({})).await };
    let shown = |list: &Value, id: &str| {
        let records = list["records"].as_array().unwrap();
        let card = records.iter().find(|card| card["elicitationId"] == id);
        card.unwrap()["requirePresence"] == true
    };
    let before = list().await;
    assert!(!shown(&before, &id));

    let (items, mut watched) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let watch = tokio::spawn(async move {
        let request = br#"{"method":"consent.watch_pending","params":{}}"#;
        handler
            .handle_watch_stamped(&phone(), request, &OperatorWatch(items))
            .await
    });
    assert_eq!(next_operator_item(&mut watched).await["type"], "reread");
    f.set_card_check("tap_and_check").await;
    let item = next_operator_item(&mut watched).await;
    assert_eq!(item["type"], "changed");
    assert_eq!(item["card"]["elicitationId"], id);
    assert_eq!(item["card"]["requirePresence"], true);

    let after = list().await;
    assert_ne!(after["revision"], before["revision"]);
    assert!(shown(&after, &id));
    assert!(!shown(&after, &other));
    // An answer from the app that hasn't heard of it yet.
    let old = f.phone_answer(&id, "allow_once", false).await;
    assert_eq!(old["code"], "elicitation_presence_required");
    assert_eq!(f.get(&id).await["state"], "pending");
    // The same setting again changes nothing.
    f.set_card_check("tap_and_check").await;
    assert_eq!(list().await["revision"], after["revision"]);
    assert_eq!(f.phone_answer(&id, "allow_once", true).await["ok"], true);
    assert_eq!(
        next_operator_item(&mut watched).await["card"]["state"],
        "answered"
    );
    assert!(watched.try_recv().is_err());
    watch.abort();
}

/// Apps kept the card from before the restart, so a setting that was changed
/// meanwhile has to reach them as a change of the card.
#[tokio::test]
async fn open_cards_follow_a_setting_that_changed_while_approvals_was_stopped() {
    let mut f = Fixture::open(None).await;
    f.set_card_check("tap").await;
    let id = f.request(&direct(), everyday()).await;
    let revision = |list: &Value| list["revision"].clone();
    let list = ok(&f.handler, &phone(), "consent.list_pending", json!({})).await;
    f.reopen(None).await;
    f.set_card_check("tap_and_check").await;
    assert_eq!(f.phone_card(&id).await["requirePresence"], true);
    let after = ok(&f.handler, &phone(), "consent.list_pending", json!({})).await;
    assert_ne!(revision(&after), revision(&list));
}

/// The setting can arrive before the store is open.
#[tokio::test]
async fn a_setting_that_arrives_first_counts_when_the_store_opens() {
    let f = Fixture::unopened();
    f.set_card_check("tap").await;
    f.handler.hello_ack(&f.ack(None)).await;
    let id = f.request(&direct(), everyday()).await;
    assert!(f.phone_card(&id).await.get("requirePresence").is_none());
}
