//! Everyday permissions that a device's second key signs after a tap, without
//! "Verify it's you".

use cingulate_grant::Holder;
use cortexkit_fleet_records::verify_tapped;

use super::*;

const TAP_REFUSED: &str =
    "a tap isn't enough for this answer; sign again with the key that asks for \"Verify it's you\"";

/// A permission for a plugin that an agent uses.
fn everyday(id: u8) -> Value {
    email_card(Permission::new(id, "plexus", NOW).filed())
}

/// The same for everything on the computer, which always needs the check.
fn not_everyday(id: u8) -> Value {
    let mut permission = Permission::new(id, "plexus", NOW);
    permission.rows[0].holder = Holder::Computer;
    email_card(permission.filed())
}

fn with_check(mut card: Value, pointer: &str) -> Value {
    card.pointer_mut(pointer).unwrap()["require_presence"] = json!(true);
    card
}

impl Cards {
    /// The setting is "tap", and Connected Devices knows both keys of a device.
    async fn with_second_key() -> (Self, Device) {
        let cards = Self::open().await;
        let second = Device::new(9);
        cards.set("tap").await;
        cards
            .service
            .know_both(json!([cards.device.known()]), json!([second.known()]));
        (cards, second)
    }

    async fn set(&self, value: &str) {
        card_check::set(&self.f.handler, value).await;
    }

    async fn list(&self) -> Value {
        let params = json!({"clientFeatures": features()});
        ok(&self.f.handler, &self.phone, "consent.list_pending", params).await
    }

    async fn always(&self, id: &str) -> Value {
        self.card(id, features()).await["options"][1]["grant"].clone()
    }

    /// An answer that must ask for a signature by the first key.
    async fn needs_check(&self, params: Value) {
        let queued = self.outbox();
        let refused = self.answer(params).await;
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(refused["code"], "elicitation_presence_required");
        assert_eq!(refused["message"], TAP_REFUSED);
        assert_eq!(refused["elicitation"]["state"], "pending");
        assert_eq!(self.outbox(), queued);
    }

    async fn history(&self) -> Value {
        ok(&self.f.handler, &self.phone, "consent.history", json!({})).await
    }
}

#[tokio::test]
async fn a_card_says_tap_only_if_permission_setting_and_card_all_allow_it() {
    let (c, _) = Cards::with_second_key().await;
    for (id, card, setting, says) in [
        (1, everyday(1), "tap", "tap"),
        (2, everyday(2), "tap_and_check", "check"),
        (3, not_everyday(3), "tap", "check"),
        (4, with_check(everyday(4), ""), "tap", "check"),
        (5, with_check(everyday(5), "/options/1"), "tap", "check"),
        // Another choice asks for the check, not the one with the permission.
        (6, with_check(everyday(6), "/options/0"), "tap", "tap"),
    ] {
        c.set(setting).await;
        let filed = c.file(card).await;
        assert_eq!(c.always(&filed).await["signing"], says, "permission {id}");
        let list = c.list().await;
        let listed = list["records"].as_array().unwrap().last().unwrap();
        assert_eq!(listed["options"][1]["grant"]["signing"], says, "{id}");
    }

    let unknown = Cards::open().await;
    let id = unknown.file(everyday(1)).await;
    assert_eq!(unknown.always(&id).await["signing"], "check");
}

#[tokio::test]
async fn each_ticked_permission_says_for_itself_whether_a_tap_is_enough() {
    let (c, _) = Cards::with_second_key().await;
    let sections = |id: u8| {
        let mut chat = section("chat", id + 1, "plexus", NOW);
        chat["grant"]["records"][0]["holders"]["birch"] = json!({"holder": {"kind": "computer"}});
        install_card(vec![section("gmail", id, "plexus", NOW), chat])
    };
    let says = |picked: &Value| -> Vec<Value> {
        let grants = picked["grants"].as_array().unwrap();
        grants
            .iter()
            .map(|grant| grant["signing"].clone())
            .collect()
    };
    let id = c.file(sections(1)).await;
    let mixed = json!({"gmail": ["cedar"], "chat": ["cedar", "birch"]});
    assert_eq!(says(&c.picked(&id, &mixed).await), ["tap", "check"]);
    // The same section, without the tick that needs the check.
    let both = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    assert_eq!(says(&c.picked(&id, &both).await), ["tap", "tap"]);
    c.set("tap_and_check").await;
    assert_eq!(says(&c.picked(&id, &both).await), ["check", "check"]);

    c.set("tap").await;
    let asks = c.file(with_check(sections(3), "")).await;
    assert_eq!(says(&c.picked(&asks, &both).await), ["check", "check"]);
}

#[tokio::test]
async fn a_tap_is_enough_for_one_everyday_permission_and_is_no_check() {
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(everyday(1)).await;
    let grant = c.always(&id).await;
    let mut params = c.params(&id, "always_exact", None, second.sign(&[&grant]));
    // What the app says about itself makes no check out of a tap.
    params["userPresence"] = json!("verified");
    let production = Stamp {
        production_peer_build: true,
        ..c.phone.clone()
    };
    let answered = ok(&c.f.handler, &production, "consent.answer", params.clone()).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let again = ok(&c.f.handler, &production, "consent.answer", params).await;
    assert_eq!(again["alreadyAnswered"], true);
    assert_eq!(c.outbox(), queued(&[1]));
    let read = c.read_back(&id).await;
    let history = c.history().await;
    assert!(history.to_string().contains("Send an email"), "{history}");
    for reply in [&answered["elicitation"], &read] {
        assert!(reply.get("presence").is_none(), "{reply}");
    }
    assert!(!history.to_string().contains("verified"), "{history}");

    let install = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar", "marble"], "chat": []});
    let picked = c.picked(&install, &ticks).await;
    let signed = second.sign(&[&picked["grants"][0]]);
    let answer = c.params(&install, "install", Some(&ticks), signed);
    let answered = c.answer(answer).await;
    assert_eq!(answered["ok"], true, "{answered}");
    assert!(answered["elicitation"].get("presence").is_none());

    // The module that enforces the permission can tell that it was a tap.
    let keys = Guard(second);
    let container = read["grant_containers"][0]["container_b64url"].as_str();
    let bytes = URL_SAFE_NO_PAD.decode(container.unwrap()).unwrap();
    let context = Context {
        expected_kinds: &[Kind::Grant],
        fleet_id: &"12".repeat(16),
        machine_id: input::STUDIO,
        now_ms: NOW as u64,
        keys: &keys,
        first_apply: true,
    };
    assert!(verify(&bytes, &context).is_err());
    assert_eq!(
        verify_tapped(&bytes, &context).unwrap().record,
        record(&grant)
    );
}

/// A key book with one second key.
struct Guard(Device);

impl KeyBook for Guard {
    fn device(&self, _: &str) -> Option<DeviceKey> {
        None
    }

    fn tap_device(&self, fingerprint: &str) -> Option<DeviceKey> {
        self.0.device(fingerprint)
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        vec![]
    }
}

#[tokio::test]
async fn a_permission_that_is_not_everyday_needs_the_first_key() {
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(not_everyday(1)).await;
    let grant = c.always(&id).await;
    c.needs_check(c.params(&id, "always_exact", None, second.sign(&[&grant])))
        .await;
    let checked = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    let answered = c.answer(checked).await;
    assert_eq!(answered["ok"], true, "{answered}");
    assert_eq!(c.outbox(), queued(&[1]));
}

#[tokio::test]
async fn a_stricter_setting_changes_open_cards_and_refuses_a_tap() {
    let (c, second) = Cards::with_second_key().await;
    let answered = c.file(everyday(1)).await;
    let signed = second.sign(&[&c.always(&answered).await]);
    let tapped = c.params(&answered, "always_exact", None, signed);
    assert_eq!(c.answer(tapped.clone()).await["ok"], true);
    let id = c.file(everyday(2)).await;
    let before = c.list().await;
    assert_eq!(
        before["records"][0]["options"][1]["grant"]["signing"],
        "tap"
    );

    let (send, mut items) = mpsc::unbounded_channel();
    let (handler, phone) = (c.f.handler.clone(), c.phone.clone());
    let watch = tokio::spawn(async move {
        let request =
            json!({"method":"consent.watch_pending","params":{"clientFeatures":features()}});
        let request = serde_json::to_vec(&request).unwrap();
        handler
            .handle_watch_stamped(&phone, &request, &OperatorWatch(send))
            .await
    });
    assert_eq!(next_operator_item(&mut items).await["type"], "reread");
    c.set("tap_and_check").await;
    let item = next_operator_item(&mut items).await;
    assert_eq!(item["card"], c.card(&id, features()).await);
    assert_eq!(item["card"]["options"][1]["grant"]["signing"], "check");
    let after = c.list().await;
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["records"][0], item["card"]);
    c.set("tap_and_check").await;
    assert_eq!(c.list().await["revision"], after["revision"]);

    // The app still shows what the card said before.
    let grant = &before["records"][0]["options"][1]["grant"];
    c.needs_check(c.params(&id, "always_exact", None, second.sign(&[grant])))
        .await;
    let checked = c.params(&id, "always_exact", None, c.device.sign(&[grant]));
    assert_eq!(c.answer(checked).await["ok"], true);

    // What was answered before stays as it was.
    assert_eq!(c.always(&answered).await["signing"], "tap");
    assert_eq!(c.answer(tapped).await["alreadyAnswered"], true);
    assert_eq!(c.outbox(), queued(&[1, 2]));
    let last = next_operator_item(&mut items).await;
    assert_eq!(last["card"]["state"], "answered");
    assert!(items.try_recv().is_err());
    watch.abort();
}

#[tokio::test]
async fn the_setting_counts_that_holds_when_the_answer_is_stored() {
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(everyday(1)).await;
    let grant = c.always(&id).await;
    assert_eq!(grant["signing"], "tap");
    *c.service.stricter.lock().unwrap() = Some(c.f.handler.clone());
    c.needs_check(c.params(&id, "always_exact", None, second.sign(&[&grant])))
        .await;
    assert_eq!(c.always(&id).await["signing"], "check");
}

#[tokio::test]
async fn a_tap_never_passes_a_check_that_the_card_or_the_choice_asks_for() {
    for pointer in ["", "/options/1"] {
        let (c, second) = Cards::with_second_key().await;
        let id = c.file(with_check(everyday(1), pointer)).await;
        let grant = c.always(&id).await;
        let mut tapped = c.params(&id, "always_exact", None, second.sign(&[&grant]));
        c.needs_check(tapped.clone()).await;
        tapped["userPresence"] = json!("verified");
        c.needs_check(tapped).await;
        let checked = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
        assert_eq!(
            c.answer(checked).await["elicitation"]["presence"],
            "verified"
        );
        assert!(c.history().await.to_string().contains("verified"));
    }

    // The ticks don't say which choice the person will take.
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(with_check(install(), "/options/0")).await;
    let ticks = json!({"gmail": ["cedar"], "chat": []});
    let picked = c.picked(&id, &ticks).await;
    assert_eq!(picked["grants"][0]["signing"], "tap");
    let signed = second.sign(&[&picked["grants"][0]]);
    c.needs_check(c.params(&id, "install", Some(&ticks), signed))
        .await;
}

#[tokio::test]
async fn a_tap_is_never_enough_for_two_permissions() {
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = c.picked(&id, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let each = |first: &Device, second: &Device| {
        let one =
            |device: &Device, grant: &Value| device.sign(&[grant])["grantSignatures"][0].clone();
        json!({"grantSignatures": [one(first, grants[0]), one(second, grants[1])]})
    };
    for signed in [
        second.sign(&grants),
        each(&second, &second),
        each(&c.device, &second),
        each(&second, &c.device),
    ] {
        c.needs_check(c.params(&id, "install", Some(&ticks), signed))
            .await;
    }
    let checked = c.params(&id, "install", Some(&ticks), c.device.sign(&grants));
    assert_eq!(c.answer(checked).await["ok"], true);
    assert_eq!(c.outbox(), queued(&[2, 3]));
}

#[tokio::test]
async fn a_tap_on_something_else_is_a_wrong_signature_everywhere() {
    let (c, second) = Cards::with_second_key().await;
    for card in [
        everyday(1),
        not_everyday(2),
        with_check(everyday(3), "/options/1"),
    ] {
        let id = c.file(card).await;
        let mut signed = second.sign(&[&c.always(&id).await]);
        signed["grantSignatures"][0]["signature_b64url"] =
            json!(second.signature(b"something else"));
        let message = c.refused(c.params(&id, "always_exact", None, signed)).await;
        assert!(message.contains("something else"), "{message}");
    }
}

#[tokio::test]
async fn a_second_key_that_was_removed_does_not_count() {
    let (c, second) = Cards::with_second_key().await;
    let id = c.file(everyday(1)).await;
    let grant = c.always(&id).await;
    let params = c.params(&id, "always_exact", None, second.sign(&[&grant]));
    // The card was filed before the removal, or after it.
    for removed_after in [NOW + 1, NOW] {
        let mut removed = second.known();
        removed["removed_after"] = json!(removed_after);
        c.service
            .know_both(json!([c.device.known()]), json!([removed]));
        c.needs_check(params.clone()).await;
    }
}

#[tokio::test]
async fn a_key_in_both_lists_counts_in_neither() {
    let (c, second) = Cards::with_second_key().await;
    let known = json!([second.known()]);
    c.service.know_both(known.clone(), known);
    // Not as a first key: it passes no check.
    let id = c.file(with_check(everyday(1), "")).await;
    let signed = second.sign(&[&c.always(&id).await]);
    let refused = c.answer(c.params(&id, "always_exact", None, signed)).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    assert!(refused.get("message").is_none());
    // Nor as a second key, which would be refused here. It is like a key that nobody
    // knows: the issuer decides.
    let id = c.file(not_everyday(2)).await;
    let signed = second.sign(&[&c.always(&id).await]);
    let answered = c.answer(c.params(&id, "always_exact", None, signed)).await;
    assert_eq!(answered["ok"], true, "{answered}");
    assert!(answered["elicitation"].get("presence").is_none());
}

#[tokio::test]
async fn an_older_connected_devices_knows_no_second_keys() {
    let (c, second) = Cards::with_second_key().await;
    c.service.know(json!([c.device.known()]));
    let id = c.file(with_check(everyday(1), "")).await;
    let grant = c.always(&id).await;
    let tapped = c.params(&id, "always_exact", None, second.sign(&[&grant]));
    let refused = c.answer(tapped).await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    let checked = c.params(&id, "always_exact", None, c.device.sign(&[&grant]));
    assert_eq!(
        c.answer(checked).await["elicitation"]["presence"],
        "verified"
    );
}

#[tokio::test]
async fn a_signer_that_nobody_knows_is_left_to_the_issuer() {
    let (c, _) = Cards::with_second_key().await;
    c.set("tap_and_check").await;
    let stranger = Device::new(8);
    let id = c.file(everyday(1)).await;
    let signed = stranger.sign(&[&c.always(&id).await]);
    let answered = c.answer(c.params(&id, "always_exact", None, signed)).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let id = c.file(install()).await;
    let ticks = json!({"gmail": ["cedar"], "chat": ["cedar"]});
    let picked = c.picked(&id, &ticks).await;
    let grants: Vec<_> = picked["grants"].as_array().unwrap().iter().collect();
    let signed = c.params(&id, "install", Some(&ticks), stranger.sign(&grants));
    let answered = c.answer(signed).await;
    assert_eq!(answered["ok"], true, "{answered}");
    assert!(answered["elicitation"].get("presence").is_none());
    assert_eq!(c.outbox(), queued(&[1, 2, 3]));
}
