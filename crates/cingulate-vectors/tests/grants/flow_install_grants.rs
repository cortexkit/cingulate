use crate::flow_install_grants;
use crate::grant_card;
use crate::support;

use cingulate_grant::{Decision, GrantInput};
use flow_install_grants::{
    answer, api_key, basal, connect_flow_samples, features, filing, fixture, fleet_cases,
    fleet_refusals, refusal, routes, site_login,
    v2::{
        self,
        list_signature::{digest, outbox, refused, Device},
    },
    vault_declared, Prepared, FEATURES, LOCAL,
};
use serde_json::json;

#[tokio::test]
async fn flow_install_grants_vectors_match_real_handler() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("flow-install-grants/v1")));
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("flow-install-fleet-statements/v1")));
    flow_install_grants::check(&flow_install_grants::generate().await);
}

#[tokio::test]
async fn install_list_vectors_match_real_handler() {
    v2::list_signature::check(v2::CORPUS, &v2::generate().await);
}

/// The envelope belongs to the signed list, so another envelope is another
/// answer although every record is the same.
#[tokio::test]
async fn a_changed_envelope_digest_is_a_different_answer() {
    let [_, (_, card), ..] = v2::cards();
    let device = Device::p256(7);
    let phone = grant_card::phone();
    let (f, id) = card.file().await;
    let approve =
        |envelope: String| card.approve(&id, &device, &[&card.digests()[..], &[envelope]].concat());
    let first = approve(card.vault_envelope(&device).unwrap().sha256());
    let stored = f.ok(&phone, "consent.answer", first.clone()).await;
    assert_eq!(stored["ok"], true, "{stored}");
    let queued = outbox(&f);
    let other = approve(digest(b"another envelope"));
    let other = f.ok(&phone, "consent.answer", other).await;
    assert_eq!(other["code"], "conflict", "{other}");
    let again = f.ok(&phone, "consent.answer", first).await;
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    assert_eq!(outbox(&f), queued);
}

/// One signed thing keeps one `grantSignatures` entry; a choice that signs
/// 2 or more things (two keys, or a key and a connection's envelope) refuses
/// `grantSignatures` and leaves the card pending.
#[tokio::test]
async fn install_cards_take_grant_signatures_only_for_one_signed_thing() {
    for (name, card) in v2::cards() {
        let envelope = card.vault_envelope(&Device::p256(7)).is_some();
        let takes_list = card.digests().len() + usize::from(envelope) >= 2;
        for (route, operator, scalar) in v2::routes() {
            let (f, id) = card.file().await;
            let answer = card.approve_each(&id, scalar);
            if takes_list {
                let refusal = refused(&f, &operator, answer.clone(), "grantListSignature").await;
                assert!(
                    refusal["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("app has to be updated"),
                    "{name} on {route}: {refusal}"
                );
                let mut one_entry = answer;
                one_entry["grantSignatures"] = json!([one_entry["grantSignatures"][0].clone()]);
                refused(&f, &operator, one_entry, "grantListSignature").await;
            } else {
                let reply = f.ok(&operator, "consent.answer", answer).await;
                assert_eq!(reply["ok"], true, "{name} on {route}: {reply}");
            }
        }
    }
}

/// Every list signature on the real-form cards verifies over list text this
/// test rebuilds from the records inside the containers and the vault's
/// envelope, rather than from the generator's signed text or digest list.
#[test]
fn real_install_list_signatures_verify_over_rebuilt_list_text() {
    use std::{fs, path::Path};

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use p256::ecdsa::{signature::Verifier as _, Signature, VerifyingKey};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    fn decode(value: &Value) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(value.as_str().unwrap()).unwrap()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    fn read_json(dir: &Path, name: &str) -> Value {
        serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap()
    }

    let root = support::corpus("flow-install-grants-v2");
    let mixed = read_json(&root, "real-mixed-flow-and-connection.json");
    let two = read_json(&root, "real-two-keys.json");
    let signing_input = read_json(&root, "signing-input.json");

    // The two-key card files the mixed card's params with only `secrets` replaced.
    let mut mixed_rest = mixed["filing"]["params"].clone();
    let mut two_rest = two["filing"]["params"].clone();
    let mixed_secrets = mixed_rest["flow_install"]["secrets"].take();
    let two_secrets = two_rest["flow_install"]["secrets"].take();
    assert_eq!(mixed_rest, two_rest);

    for (name, card, secrets, grant_count, has_envelope) in [
        (
            "real-mixed-flow-and-connection",
            &mixed,
            &mixed_secrets,
            1usize,
            true,
        ),
        ("real-two-keys", &two, &two_secrets, 2usize, false),
    ] {
        let secrets = secrets.as_array().unwrap();
        let mut top: Vec<_> = card
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        top.sort_unstable();
        assert_eq!(top, ["approve", "decline", "filing", "get"]);
        assert_eq!(card["filing"]["method"], "consent.request");
        assert!(card["filing"]["reply"]["elicitation_id"].is_string());
        let body = &card["filing"]["params"];
        for member in ["binding", "dedup_key"] {
            assert!(body.get(member).is_some(), "{name} missing {member}");
        }
        for member in [
            "flow_id",
            "version",
            "code_hash",
            "script",
            "manifest_json",
            "flow_identity",
        ] {
            assert!(
                body["flow_install"].get(member).is_some(),
                "{name} missing flow_install.{member}"
            );
        }
        assert!(body["flow_install"].get("flow").is_none());
        assert_eq!(body["options"][0]["id"], "approve");
        assert_eq!(body["options"][1]["id"], "decline");
        assert_eq!(body["default"], "decline");
        assert_eq!(card["get"]["reply"]["signatureList"], json!(true));
        assert_eq!(
            card["get"]["reply"]["flowInstall"]["secrets"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        if has_envelope {
            assert!(secrets[0].get("grant").is_some());
            assert!(secrets[1].get("statement_b64url").is_some());
        } else {
            for secret in secrets {
                assert!(secret.get("grant").is_some());
                assert!(secret.get("statement_b64url").is_none());
            }
            assert_ne!(secrets[0]["request_id"], secrets[1]["request_id"]);
            let subject_of = |entry: &Value| {
                let payload = decode(&entry["grant"]["payload_b64url"]);
                let payload: Value = serde_json::from_slice(&payload).unwrap();
                payload["rows"][0]["subject"].clone()
            };
            let first = subject_of(&secrets[0]);
            let second = subject_of(&secrets[1]);
            assert_eq!(first["kind"], "credential");
            assert_eq!(first["id"], "credential:apikey:openai");
            assert_eq!(second["kind"], "credential");
            assert_eq!(second["id"], "credential:apikey:openai:example-team");
        }

        let approve = card["approve"].as_object().unwrap();
        let mut route_names: Vec<_> = approve.keys().map(String::as_str).collect();
        route_names.sort_unstable();
        assert_eq!(
            route_names,
            ["local-desktop", "paired-desktop", "paired-phone"]
        );

        for route in ["paired-phone", "paired-desktop", "local-desktop"] {
            let entry = &card["approve"][route];
            assert_eq!(entry["answer"]["method"], "consent.answer");
            assert_eq!(entry["answer"]["reply"]["ok"], true);
            assert_eq!(entry["answer"]["params"]["choiceId"], "approve");
            assert!(entry["answer"]["params"].get("grantSignatures").is_none());
            assert_eq!(entry["filer_get"]["method"], "consent.get");
            assert_eq!(entry["filer_await"]["method"], "consent.await");
            assert_eq!(entry["filer_await"]["reply"], entry["filer_get"]["reply"]);
            assert_eq!(entry.get("vault_part").is_some(), has_envelope);

            let list = &entry["answer"]["params"]["grantListSignature"];
            let signer = list["signer"].as_str().unwrap();
            let containers = entry["filer_get"]["reply"]["grant_containers"]
                .as_array()
                .unwrap();
            assert_eq!(containers.len(), grant_count);

            let mut digests = Vec::new();
            for container in containers {
                let bytes = decode(&container["container_b64url"]);
                let wire: Value = serde_json::from_slice(&bytes).unwrap();
                let record_bytes = serde_jcs::to_vec(&wire["record"]).unwrap();
                let filed = secrets
                    .iter()
                    .filter(|secret| secret.get("grant").is_some())
                    .find(|secret| decode(&secret["grant"]["record_b64url"]) == record_bytes)
                    .unwrap_or_else(|| {
                        panic!("{name} {route}: container record is not on the card")
                    });
                assert_eq!(
                    decode(&wire["payload"]),
                    decode(&filed["grant"]["payload_b64url"])
                );
                assert_eq!(container["grant_id"], wire["record"]["id"]);
                assert_eq!(container["request_id"], filed["request_id"]);
                assert_eq!(wire["signature"], list["signature_b64url"]);
                assert_eq!(wire["signer"]["fingerprint"].as_str().unwrap(), signer);
                assert_eq!(wire["signer"]["key"], "device");
                assert_eq!(wire["digests"], list["digests"]);
                digests.push(sha256_hex(&record_bytes));
            }

            if has_envelope {
                let part = &entry["vault_part"];
                let envelope_bytes = decode(&part["call"]["params"]["envelope_b64url"]);
                assert_eq!(
                    envelope_bytes,
                    serde_jcs::to_vec(&part["envelope"]).unwrap()
                );
                assert_eq!(
                    part["envelope"]["device_fingerprint"].as_str().unwrap(),
                    signer
                );
                assert_eq!(part["envelope"]["decision"], "allow");
                assert_eq!(part["call"]["params"]["digests"], list["digests"]);
                assert_eq!(
                    part["call"]["params"]["signature_b64url"],
                    list["signature_b64url"]
                );
                let items = part["envelope"]["items"].as_array().unwrap();
                let statements: Vec<_> = secrets
                    .iter()
                    .filter(|secret| secret.get("statement_b64url").is_some())
                    .collect();
                assert_eq!(items.len(), statements.len());
                for item in items {
                    let on_card = statements.iter().any(|secret| {
                        item["request_id"] == secret["request_id"]
                            && item["statement_sha256"]
                                == json!(sha256_hex(&decode(&secret["statement_b64url"])))
                    });
                    assert!(
                        on_card,
                        "{name} {route}: envelope item {item} is not a statement"
                    );
                }
                digests.push(sha256_hex(&envelope_bytes));
            }

            digests.sort();
            assert_eq!(digests.len(), 2);
            assert!(digests[0] < digests[1], "digests must be distinct");
            assert_eq!(list["digests"], json!(digests));

            let text = serde_jcs::to_vec(&json!({
                "kind": "signature-list/v1",
                "digests": digests,
                "signer": {"key": "device", "fingerprint": signer},
            }))
            .unwrap();

            let recorded = &signing_input[name][route];
            let public_key = decode(&recorded["public_key_b64url"]);
            assert_eq!(sha256_hex(&public_key), signer);
            assert_eq!(recorded["signature_b64url"], list["signature_b64url"]);
            assert_eq!(decode(&recorded["text_b64url"]), text);

            let key = VerifyingKey::from_sec1_bytes(&public_key).unwrap();
            let signature = Signature::from_der(&decode(&list["signature_b64url"])).unwrap();
            assert!(signature.normalize_s().is_none());
            key.verify(&text, &signature).unwrap();
            assert!(key.verify(b"not the list text", &signature).is_err());
        }

        let decline = &card["decline"];
        assert_eq!(decline["answer"]["params"]["choiceId"], "decline");
        assert!(decline["answer"]["params"]
            .get("grantListSignature")
            .is_none());
        assert!(decline["answer"]["params"].get("grantSignatures").is_none());
        assert_eq!(decline["filer_get"]["method"], "consent.get");
        assert_eq!(decline["filer_await"]["method"], "consent.await");
        assert_eq!(
            decline["filer_await"]["reply"],
            decline["filer_get"]["reply"]
        );
        assert_eq!(
            decline["filer_get"]["reply"]["answered_choice_id"],
            "decline"
        );
        assert!(decline["filer_get"]["reply"]
            .get("grant_containers")
            .is_none());
    }
}

#[tokio::test]
async fn pretag_connect_flow_still_replays_through_approvals() {
    const MACHINE: &str = "0000000000000000000000000000000a";
    let source = connect_flow_samples::source(false);
    routes(&vault_declared(&source, MACHINE)).await;
    let fleet = fleet_cases(&source, MACHINE);
    for (_, _, card) in &fleet {
        routes(card).await;
    }
    fleet_refusals(&fleet[0].2, &fleet[2].2, &source).await;
}

/// A key without a time limit next to one that ends early and takes the place
/// of another permission.
fn limited_install() -> [Prepared; 2] {
    let limited = GrantInput {
        grant_id: "0c".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![site_login()],
        computers: vec![LOCAL.into()],
        expires_at_ms: Some(grant_card::NOW as i64 + 1_000),
        replaces: vec!["0d".repeat(16)],
    };
    [
        Prepared::new(11, api_key()),
        Prepared::from_input(12, limited),
    ]
}

#[tokio::test]
async fn an_install_card_says_when_a_permission_ends_and_what_it_replaces() {
    let f = fixture(true).await;
    let id = f.request(&basal(), filing(&limited_install())).await;
    let mut params = features(&FEATURES);
    params["elicitationId"] = json!(id);
    let card = f.ok(&grant_card::phone(), "consent.get", params).await;
    let secrets = &card["flowInstall"]["secrets"];
    assert_eq!(
        secrets[1]["grant"]["expires_at_ms"],
        grant_card::NOW + 1_000
    );
    assert_eq!(secrets[1]["grant"]["replaces"], json!(["0d".repeat(16)]));
    // A permission that lasts and replaces nothing keeps the shape it had.
    let mut members: Vec<_> = secrets[0]["grant"].as_object().unwrap().keys().collect();
    members.sort();
    assert_eq!(members, ["payload_b64url", "record_b64url", "rows"]);
}

#[tokio::test]
async fn an_install_is_refused_once_one_of_its_permissions_has_ended() {
    let f = fixture(true).await;
    let phone = grant_card::phone();
    let grants = limited_install();
    let id = f.request(&basal(), filing(&grants)).await;
    f.clock.set(grant_card::NOW as i64 + 1_000);
    let device = v2::list_signature::Device::p256(7);
    let digests: Vec<String> = grants
        .iter()
        .map(|grant| v2::list_signature::record_digest(&grant.entry()["grant"]))
        .collect();
    let mut approval = answer(&id, "install", None);
    approval["grantListSignature"] = device.sign_list(&digests);
    let refused = f
        .call(&phone, "consent.answer", approval)
        .await
        .unwrap_err();
    refusal(
        &json!({"reply":{"error":refused}}),
        "elicitation_expired",
        "has ended",
    );
    assert!(flow_install_grants::outbox(&f).is_empty());

    // The filer still finds its open card, and gets no new one once it is closed.
    assert_eq!(f.request(&basal(), filing(&grants)).await, id);
    let declined = f
        .ok(&phone, "consent.answer", answer(&id, "decline", None))
        .await;
    assert_eq!(declined["ok"], true, "{declined}");
    let refused = f.call(&basal(), "consent.request", filing(&grants)).await;
    refusal(
        &json!({"reply":{"error":refused.unwrap_err()}}),
        "elicitation_invalid_request",
        "flow_install.secrets[1].grant.payload_b64url.expires_at_ms: has passed",
    );
}
