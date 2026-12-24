//! `target.id`: the catalog name of the plugin or service that a card is about.
use super::*;

const MAIL: &str = "@example/plugin-mail";

fn filing(id: Option<&str>) -> Value {
    let mut card = body();
    card["dedup_key"] = json!("mail");
    card["target"] = json!({"kind":"app","label":"Mail"});
    if let Some(id) = id {
        card["target"]["id"] = json!(id);
    }
    card
}

#[tokio::test]
async fn every_reader_gets_the_id_as_it_was_filed() {
    let f = Fixture::open(None).await;
    let id = f.request(&direct(), filing(Some(MAIL))).await;
    let expected = json!({"kind":"app","label":"Mail","id":MAIL});
    let callosum = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let phone = bound_surface(callosum, "fed-phone:0123456789abcdef0123456789abcdef");
    let h = &f.handler;
    for reader in [&operator(), &phone] {
        let card = ok(h, reader, "consent.get", json!({"elicitationId":id})).await;
        assert_eq!(card["target"], expected);
        let list = ok(h, reader, "consent.list_pending", json!({})).await;
        assert_eq!(list["records"][0]["target"], expected);
    }
    // The requester's own form.
    assert_eq!(f.get(&id).await["target"], expected);
    let params = json!({"elicitationId":id,"choiceId":"deny"});
    ok(h, &operator(), "consent.answer", params).await;
    let history = ok(h, &operator(), "consent.history", json!({})).await;
    assert_eq!(history["entries"][0]["target"], expected);
}

#[tokio::test]
async fn a_new_id_changes_the_open_card_in_place() {
    let f = Fixture::open(None).await;
    let id = f.request(&direct(), filing(None)).await;
    let reader = operator();
    let list = || ok(&f.handler, &reader, "consent.list_pending", json!({}));
    let mut revision = list().await["revision"].clone();
    for name in [MAIL, "@example/plugin-post"] {
        assert_eq!(f.request(&direct(), filing(Some(name))).await, id);
        let now = list().await;
        assert_eq!(now["records"].as_array().unwrap().len(), 1);
        assert_eq!(now["records"][0]["target"]["id"], name);
        assert_ne!(now["revision"], revision, "a watching app hears of it");
        revision = now["revision"].clone();
    }
    // The label is what the person reads, so another one is another card.
    let mut renamed = filing(Some(MAIL));
    renamed["target"]["label"] = json!("Post");
    assert_ne!(f.request(&direct(), renamed).await, id);
}
