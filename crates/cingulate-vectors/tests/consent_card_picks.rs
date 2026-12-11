#[path = "support/card_picks.rs"]
mod card_picks;
mod support;

use std::{collections::BTreeSet, fs};

use card_picks::Version;
use ck_cingulate::Stamp;
use serde_json::json;
use sha2::{Digest, Sha256};
use support::Fixture;

#[tokio::test]
async fn consent_card_picks_vectors_match_trusted_handler() {
    assert_vectors(
        Version::V1,
        "ca8d2d1f0096d84451ac218d88a634f1eb2c309f874967797015bc4b85e9c817",
    )
    .await;
}

#[tokio::test]
async fn consent_card_picks_v2_vectors_match_trusted_handler() {
    assert_vectors(
        Version::V2,
        "c524cb5bad24b15da2b145e9ab32167655b9eaad333836bf9edbc18eb18fd94b",
    )
    .await;
}

async fn assert_vectors(version: Version, manifest_digest: &str) {
    let root = support::corpus(version.corpus());
    let files = card_picks::generate(version).await;
    let names: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|file| file.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, files.keys().map(|name| name.to_string()).collect());
    for (name, generated) in files {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
    let manifest = fs::read(root.join("SHA256SUMS")).unwrap();
    assert_eq!(format!("{:x}", Sha256::digest(manifest)), manifest_digest);
}

#[tokio::test]
async fn presence_and_picks_can_be_requested_independently() {
    let fixture = Fixture::open(None).await;
    let requester = support::owner();
    let phone = Stamp {
        harness: "fed-phone:0123456789abcdef0123456789abcdef".into(),
        production_peer_build: true,
        ..support::operator()
    };
    let mut body = card_picks::filing();
    body.as_object_mut().unwrap().remove("card_picks");
    body.as_object_mut().unwrap().remove("picks_digest");
    let id = fixture.request(&requester, body).await;
    let no_real_check = Stamp {
        operator_surface: true,
        operator_app: Some("not-alfonso-desktop".into()),
        production_peer_build: true,
        ..support::stamp("direct")
    };
    let answer = json!({"elicitationId":id,"choiceId":"approve","userPresence":"verified"});
    let refused = fixture
        .ok(&no_real_check, "consent.answer", answer.clone())
        .await;
    assert_eq!(refused["code"], "elicitation_presence_required");
    assert_eq!(refused["elicitation"]["state"], "pending");
    let mut extra_picks = answer.clone();
    extra_picks["selections"] = json!({});
    let refused = fixture.ok(&phone, "consent.answer", extra_picks).await;
    assert_eq!(refused["code"], "elicitation_invalid_choice");
    let settled = fixture.ok(&phone, "consent.answer", answer).await;
    assert_eq!(settled["ok"], true);
    assert_eq!(settled["elicitation"]["presence"], "verified");
    assert!(settled["elicitation"].get("selections").is_none());
    assert!(settled["elicitation"].get("picksDigest").is_none());

    let mut body = card_picks::filing();
    body["require_presence"] = json!(false);
    let id = fixture.request(&requester, body.clone()).await;
    let settled = fixture
        .ok(
            &phone,
            "consent.answer",
            json!({
                "elicitationId":id,"choiceId":"approve","userPresence":"verified",
                "picksDigest":body["picks_digest"],"selections":{"calendars":["orchard"],"chats":[]}
            }),
        )
        .await;
    assert_eq!(settled["ok"], true);
    assert_eq!(
        settled["elicitation"]["selections"],
        json!({"calendars":["orchard"],"chats":[]})
    );
    assert!(settled["elicitation"].get("requirePresence").is_none());
    assert!(settled["elicitation"].get("presence").is_none());
    let requester_record = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(requester_record["require_presence"], false);
}

#[tokio::test]
async fn expired_and_withdrawn_cards_keep_the_card_digest_without_a_settlement_mark() {
    let fixture = Fixture::open(None).await;
    let requester = support::owner();
    let mut body = card_picks::filing();
    body["expires_in_ms"] = json!(1);
    let expired = fixture.request(&requester, body.clone()).await;
    fixture.clock.set(support::NOW + 1);
    let withdrawn = fixture.request(&requester, body.clone()).await;
    let value = fixture
        .ok(
            &requester,
            "consent.withdraw",
            json!({"elicitation_id":withdrawn}),
        )
        .await;
    assert_eq!(value["state"], "withdrawn");
    let outcomes = fixture
        .ok(
            &support::stamp("reserved:prefrontal-core"),
            "consent.outcomes",
            json!({"since":0}),
        )
        .await;
    let records = outcomes["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for (record, (id, state)) in records
        .iter()
        .zip([(&expired, "expired"), (&withdrawn, "withdrawn")])
    {
        assert_eq!(record["elicitation_id"], *id);
        assert_eq!(record["state"], state);
        assert_eq!(record["picks_digest"], body["picks_digest"]);
        assert!(record.get("selections").is_none());
        assert!(record.get("presence").is_none());
    }
}
