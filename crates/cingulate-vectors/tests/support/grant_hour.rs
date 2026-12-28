//! Cards that offer a permission for an hour whose record the device builds at the
//! person's yes. They go through the real handler.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{hour_grant, GrantPayload, RecordFacts};
use ck_cingulate::Stamp;
use cortexkit_fleet_records::{Computers, Record};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    grant_variants::signature,
    secret_sign_in::{self, delivered_until, login_statement, only_use, payload},
    secret_use::{DEVICE, NOW},
    secret_use_envelope::{
        answer_for_duration, capture, flat_fleet_statements, fleet_signature, local_desktop,
        machine_id, operator, paired_desktop, statement_filing, vault, vault_fixture,
    },
};

pub const CORPUS: &str = "grant-hour-v1";
pub const FEATURE: &str = "grant-hour";
const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;
/// The lasting permission without the workers, with them, and the hour.
const ALONE: &str = "37373737373737373737373737373737";
const WORKERS: &str = "38383838383838383838383838383838";
const HOUR: &str = "39393939393939393939393939393939";
const FIRST_KEY: [u8; 32] = [7; 32];

struct Card {
    statement: Value,
    filing: Value,
}

fn encoded(object: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(object).unwrap())
}

fn bytes(text: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap()
}

fn decoded(object: &Value) -> Value {
    serde_json::from_slice(&bytes(object)).unwrap()
}

/// A permission that can be delivered for a week, so that a yes in the card's last hour
/// still reaches the other computers.
fn permission(
    statement: &Value,
    action: Value,
    id: &str,
    workers: bool,
    end: Option<i64>,
) -> Value {
    let payload = payload(statement, json!([action]), id, workers, end);
    delivered_until(NOW + 7 * DAY_MS, &payload, id)
}

/// A card that waits for a day.
fn card(mut statement: Value, action: Value) -> Card {
    statement["durations"] = json!(["once", "session"]);
    statement["scope"]["owner"] = json!("reserved:prefrontal");
    statement["request_expires_at_ms"] = json!(NOW + DAY_MS);
    let lasting = [(ALONE, false), (WORKERS, true)]
        .map(|(id, workers)| permission(&statement, action.clone(), id, workers, None));
    let filing = json!({"kind":"grant","dedup_key":statement["request_id"],"grant":{
        "alternatives":lasting,
        "local_choices":["once", "session"],
        "local_statement_b64url":encoded(&statement),
        "hour":{"grant_id":HOUR,"from":ALONE},
    }});
    Card { statement, filing }
}

fn key_card() -> Card {
    let [(_, statement, _), ..] = flat_fleet_statements();
    card(statement, only_use())
}

fn login_card() -> Card {
    card(login_statement(), secret_sign_in::sign_in())
}

impl Card {
    fn features(&self, hour: bool) -> Value {
        let mut features = vec![
            "grant-card",
            "grant-card-groups",
            "grant-card-secrets",
            "grant-card-alternatives",
            "secret-use-approval",
            "secret-use-envelope",
            "served-time",
        ];
        features.extend(hour.then_some(FEATURE));
        let signs_in = self.statement["sign_in"] == true;
        features.extend(signs_in.then_some(secret_sign_in::FEATURE));
        json!(features)
    }

    /// The record and payload that every side builds for a yes at `at`.
    fn built(&self, at: i64) -> Value {
        let base = &self.filing["grant"]["alternatives"][0];
        let Record::Grant(record) = Record::decode(&bytes(&base["record_b64url"])).unwrap() else {
            unreachable!()
        };
        let Computers::Listed(computers) = &record.computers else {
            unreachable!()
        };
        let facts = RecordFacts {
            id: &record.id,
            computers,
            payload_digest: &record.payload_digest,
            issued_at_ms: record.issued_at_ms as i64,
        };
        let payload = GrantPayload::decode(&bytes(&base["payload_b64url"]), facts).unwrap();
        let (record, payload) = hour_grant(&record, &payload, HOUR, at).unwrap();
        let record = Record::Grant(record);
        json!({
            "record_b64url":URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
            "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
        })
    }

    /// The answer for the hour, with a yes at `at`.
    fn hour(&self, id: &str, at: i64, key: [u8; 32]) -> Value {
        json!({"elicitationId":id,"choiceId":format!("grant:{HOUR}"),
            "clientFeatures":self.features(true),"issuedAtMs":at,
            "grantSignatures":[signature(&self.built(at), key)]})
    }

    /// The answer for another choice of this card.
    fn answer(&self, route: &str, id: &str, choice: &str, at: i64) -> Value {
        let mut params =
            json!({"elicitationId":id,"choiceId":choice,"clientFeatures":self.features(true)});
        let alternatives = &self.filing["grant"]["alternatives"];
        for (index, grant) in [ALONE, WORKERS].into_iter().enumerate() {
            if choice.ends_with(grant) {
                params["grantSignatures"] = json!([signature(&alternatives[index], key(route))]);
            }
        }
        if route == "local-desktop" || !["once", "session"].contains(&choice) {
            return params;
        }
        let signed = answer_for_duration(id, &statement_filing(&self.statement), choice, true);
        let mut envelope = decoded(&signed["envelope_b64url"]);
        for member in ["issued_at_ms", "grant_expires_at_ms"] {
            envelope[member] = json!(envelope[member].as_i64().unwrap() + at - NOW);
        }
        let envelope = encoded(&envelope);
        params["secretUseAnswer"] = json!({
            "decision":"allow","duration":choice,
            "items":[{"request_id":self.statement["request_id"],"decision":"allow"}],
            "envelope_sha256":format!("{:x}", Sha256::digest(bytes(&json!(envelope)))),
        });
        params["envelope_b64url"] = json!(envelope);
        params["signature_b64url"] = fleet_signature(&params["envelope_b64url"]);
        params
    }
}

fn key(route: &str) -> [u8; 32] {
    if route == "local-desktop" {
        [8; 32]
    } else {
        FIRST_KEY
    }
}

fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("paired-phone", operator()),
        ("paired-desktop", paired_desktop(DEVICE)),
        ("local-desktop", local_desktop()),
    ]
}

fn id(file: &Value) -> String {
    file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"))
        .to_owned()
}

/// The person presses "For an hour" at `at`.
async fn an_hour(card: &Card, route: &str, app: &Stamp, at: i64) -> Value {
    let f = vault_fixture().await;
    let file = capture(&f, &vault(), "consent.request", card.filing.clone()).await;
    let id = id(&file);
    f.clock.set(at);
    let read = json!({"elicitationId":id,"clientFeatures":card.features(true)});
    let get = capture(&f, app, "consent.get", read).await;
    let labels: Vec<_> = get["reply"]["result"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["label"].clone())
        .collect();
    let lasting = "Until you revoke it";
    assert_eq!(
        json!(labels),
        json!([
            "Once",
            "For a day",
            "For an hour",
            lasting,
            lasting,
            "Decline"
        ])
    );

    let params = card.hour(&id, at, key(route));
    let answer = capture(&f, app, "consent.answer", params.clone()).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    assert_eq!(answer["reply"]["result"]["alreadyAnswered"], false);

    let requester_get = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    let container = decoded(&requester_get["reply"]["result"]["grant_container_b64url"]);
    let built = card.built(at);
    assert_eq!(container["record"], decoded(&built["record_b64url"]));
    assert_eq!(container["payload"], built["payload_b64url"]);
    let record = &container["record"];
    assert_eq!(record["issued_at_ms"], at);
    assert_eq!(record["deliver_until_ms"], at + HOUR_MS);
    assert_eq!(
        decoded(&built["payload_b64url"])["expires_at_ms"],
        at + HOUR_MS
    );

    // The same bytes again count as the same answer, also when the hour is over.
    f.clock.set(at + 2 * HOUR_MS);
    let again = capture(&f, app, "consent.answer", params).await;
    assert_eq!(again["reply"]["result"]["alreadyAnswered"], true, "{again}");
    f.clock.set(at + MINUTE_MS);
    let later = card.hour(&id, at + MINUTE_MS, key(route));
    let another_time = capture(&f, app, "consent.answer", later).await;
    assert_eq!(another_time["reply"]["result"]["code"], "conflict");
    // No record can be built for a time before the question. That isn't the answer
    // that counts either.
    let mut early = card.hour(&id, NOW, key(route));
    early["issuedAtMs"] = json!(NOW - 1);
    let early = capture(&f, app, "consent.answer", early).await;
    assert_eq!(early["reply"]["result"]["code"], "conflict", "{early}");
    let same = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(same["reply"], requester_get["reply"]);

    let history = capture(&f, app, "consent.history", json!({})).await;
    let entry = &history["reply"]["result"]["entries"][0];
    assert_eq!(
        entry["choice"]["answer"], "Allowed for an hour",
        "{history}"
    );
    assert_eq!(entry["choice"]["standing"], true);
    let details = entry["details"].to_string();
    assert!(
        !details.contains("workers") || details.contains("not its workers"),
        "{details}"
    );

    json!({"file":file,"get":get,"built":built,"answer":answer,"the_same_again":again,
        "another_time":another_time,"requester_get":requester_get,"history":history})
}

/// The other choices of the card work as on one without the hour.
async fn other_choices(card: &Card, route: &str, app: &Stamp, at: i64) -> Value {
    let mut cases = serde_json::Map::new();
    for (name, choice) in [
        ("once", "once".to_owned()),
        ("session", "session".to_owned()),
        ("until-you-revoke-it", format!("grant:{ALONE}")),
        (
            "until-you-revoke-it-with-workers",
            format!("grant:{WORKERS}"),
        ),
        ("decline", "decline".to_owned()),
    ] {
        let f = vault_fixture().await;
        let id = f.request(&vault(), card.filing.clone()).await;
        f.clock.set(at);
        let params = card.answer(route, &id, &choice, at);
        let answer = capture(&f, app, "consent.answer", params).await;
        assert_eq!(answer["reply"]["result"]["ok"], true, "{name}: {answer}");
        let requester_get =
            capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
        cases.insert(
            name.into(),
            json!({"answer":answer,"requester_get":requester_get}),
        );
    }
    cases.into()
}

/// An app that doesn't know the hour gets the card as it is and can only decline.
async fn older_app(card: &Card, route: &str, app: &Stamp) -> Value {
    let f = vault_fixture().await;
    let id = f.request(&vault(), card.filing.clone()).await;
    let old = |mut params: Value| {
        params["clientFeatures"] = card.features(false);
        params
    };
    let get = capture(&f, app, "consent.get", old(json!({"elicitationId":id}))).await;
    assert_eq!(get["reply"]["result"]["grant"]["hour"]["from"], ALONE);
    let before = f.rows();
    let mut refused = serde_json::Map::new();
    for (name, params) in [
        ("hour", card.hour(&id, NOW, key(route))),
        ("once", card.answer(route, &id, "once", NOW)),
    ] {
        let answer = capture(&f, app, "consent.answer", old(params)).await;
        let error = &answer["reply"]["error"];
        assert_eq!(error["code"], "elicitation_invalid_choice", "{answer}");
        assert!(error["message"].as_str().unwrap().contains(FEATURE));
        refused.insert(name.into(), answer);
    }
    assert_eq!(f.rows(), before, "{route}: the card changed");
    let decline = old(card.answer(route, &id, "decline", NOW));
    let decline = capture(&f, app, "consent.answer", decline).await;
    assert_eq!(decline["reply"]["result"]["ok"], true, "{decline}");
    json!({"get":get,"refused":refused,"decline":decline})
}

/// A yes with a time that can't be right. The card stays open, and its next signature
/// counts.
async fn times() -> Value {
    let card = key_card();
    let app = operator();
    let mut cases = serde_json::Map::new();
    let arrives = NOW + 2 * HOUR_MS;
    for (code, at, last_right) in [
        ("signed_before_card", NOW - 1, NOW + HOUR_MS + 1),
        ("signed_ahead", arrives + 120_001, arrives + 120_000),
        ("hour_over", arrives - HOUR_MS, arrives - HOUR_MS + 1),
    ] {
        let f = vault_fixture().await;
        let id = f.request(&vault(), card.filing.clone()).await;
        f.clock.set(arrives);
        let mut params = card.hour(&id, at.max(NOW), FIRST_KEY);
        params["issuedAtMs"] = json!(at);
        let before = f.rows();
        let refused = capture(&f, &app, "consent.answer", params).await;
        let result = &refused["reply"]["result"];
        assert_eq!(result["ok"], false, "{refused}");
        assert_eq!(result["code"], code);
        assert_eq!(result["elicitation"]["state"], "pending");
        assert_eq!(result["elicitation"]["servedAtMs"], arrives, "{refused}");
        assert_eq!(f.rows(), before, "{code}: the card changed");
        let params = card.hour(&id, last_right, FIRST_KEY);
        let signed_again = capture(&f, &app, "consent.answer", params).await;
        assert_eq!(
            signed_again["reply"]["result"]["ok"], true,
            "{signed_again}"
        );
        cases.insert(
            code.into(),
            json!({"refused":refused,"signed_again":signed_again}),
        );
    }
    cases.into()
}

/// Answers whose members don't fit the choice.
async fn answer_refusals() -> Value {
    let card = key_card();
    let app = operator();
    let f = vault_fixture().await;
    let id = f.request(&vault(), card.filing.clone()).await;
    let without = |member: &str| {
        let mut params = card.hour(&id, NOW, FIRST_KEY);
        params.as_object_mut().unwrap().remove(member);
        params
    };
    let mut lasting = card.answer("paired-phone", &id, &format!("grant:{ALONE}"), NOW);
    lasting["issuedAtMs"] = json!(NOW);
    let mut text = card.hour(&id, NOW, FIRST_KEY);
    text["issuedAtMs"] = json!(NOW.to_string());
    let mut foreign = card.hour(&id, NOW, FIRST_KEY);
    foreign["grantSignatures"][0]["grant_id"] = json!(ALONE);
    let before = f.rows();
    let mut cases = serde_json::Map::new();
    for (name, params, expected) in [
        ("no-time", without("issuedAtMs"), "requires issuedAtMs"),
        ("time-as-text", text, "requires issuedAtMs"),
        (
            "no-signature",
            without("grantSignatures"),
            "requires grantSignatures",
        ),
        (
            "signature-of-another-record",
            foreign,
            "names no grant entry",
        ),
        ("time-on-a-lasting-permission", lasting, "not permitted"),
    ] {
        let answer = capture(&f, &app, "consent.answer", params).await;
        let error = &answer["reply"]["error"];
        assert_eq!(
            error["code"], "elicitation_invalid_answer",
            "{name}: {answer}"
        );
        assert!(
            error["message"].as_str().unwrap().contains(expected),
            "{answer}"
        );
        cases.insert(name.into(), answer);
    }
    assert_eq!(f.rows(), before);
    cases.into()
}

/// Filings that no app could show or no device could sign.
async fn filing_refusals() -> Value {
    let card = key_card();
    let statement = &card.statement;
    let hour = |member: &str, value: Value| {
        let mut filing = card.filing.clone();
        filing["grant"]["hour"][member] = value;
        filing
    };
    let mut prepared = card.filing.clone();
    let end = Some(NOW + HOUR_MS);
    let id = "40".repeat(16);
    prepared["grant"]["alternatives"][1] = permission(statement, only_use(), &id, false, end);
    let mut local = card.filing.clone();
    let mut offers_hour = statement.clone();
    offers_hour["durations"] = json!(["once", "hour", "session"]);
    local["grant"]["local_choices"] = offers_hour["durations"].clone();
    local["grant"]["local_statement_b64url"] = json!(encoded(&offers_hour));
    let mut only_local = local.clone();
    only_local["grant"].as_object_mut().unwrap().remove("hour");
    let mut replaces = card.filing.clone();
    for (index, (id, workers)) in [(ALONE, false), (WORKERS, true)].into_iter().enumerate() {
        let payload = payload(statement, json!([only_use()]), id, workers, None);
        let mut payload: Value = serde_json::from_slice(&payload).unwrap();
        payload["replaces"] = json!(["41".repeat(16)]);
        let payload = serde_jcs::to_vec(&payload).unwrap();
        replaces["grant"]["alternatives"][index] = delivered_until(NOW + 7 * DAY_MS, &payload, id);
    }
    let mut unknown = card.filing.clone();
    unknown["grant"]["hour"]["workers"] = json!(false);
    let mut cases = serde_json::Map::new();
    for (name, filing, expected) in [
        (
            "from-covers-workers",
            hour("from", json!(WORKERS)),
            "grant.hour.from: ",
        ),
        (
            "from-is-not-on-the-card",
            hour("from", json!("42".repeat(16))),
            "grant.hour.from: names no",
        ),
        ("from-replaces-a-permission", replaces, "grant.hour.from: "),
        (
            "id-of-an-alternative",
            hour("grant_id", json!(ALONE)),
            "grant.hour.grant_id: repeats",
        ),
        (
            "id-is-no-id",
            hour("grant_id", json!("an-hour")),
            "grant.hour.grant_id: expected",
        ),
        ("unknown-member", unknown, "grant.hour: unknown member"),
        (
            "beside-a-prepared-hour",
            prepared,
            "grant.hour: can't stand beside",
        ),
        ("beside-a-local-hour", local, "grant.local_choices"),
        ("local-hour-alone", only_local, "grant.local_choices"),
    ] {
        let f = vault_fixture().await;
        let file = capture(&f, &vault(), "consent.request", filing).await;
        let error = &file["reply"]["error"];
        assert_eq!(
            error["code"], "elicitation_invalid_request",
            "{name}: {file}"
        );
        let message = error["message"].as_str().unwrap();
        assert!(message.contains(expected), "{name}: {message}");
        assert!(f.rows().iter().all(Vec::is_empty), "{name}");
        cases.insert(name.into(), file);
    }

    // The hour's id is reserved like that of every other record.
    let f = vault_fixture().await;
    f.request(&vault(), card.filing.clone()).await;
    let mut second = login_card().filing;
    second["grant"]["hour"]["from"] = json!("43".repeat(16));
    let login = login_card().statement;
    for (index, (id, workers)) in [("43", false), ("44", true)].into_iter().enumerate() {
        second["grant"]["alternatives"][index] = permission(
            &login,
            secret_sign_in::sign_in(),
            &id.repeat(16),
            workers,
            None,
        );
    }
    second["dedup_key"] = json!("another-request");
    let taken = capture(&f, &vault(), "consent.request", second).await;
    let error = &taken["reply"]["error"];
    assert_eq!(error["code"], "elicitation_request_conflict", "{taken}");
    cases.insert("id-waits-on-another-card".into(), taken);
    cases.into()
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    assert_eq!(machine_id().len(), 32);
    let mut files = BTreeMap::new();
    let mut write = |name: &str, value: Value| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        files.insert(name.to_owned(), bytes);
    };
    let (card, at) = (key_card(), NOW + 5 * MINUTE_MS);
    let mut cards = serde_json::Map::new();
    let mut choices = serde_json::Map::new();
    let mut older = serde_json::Map::new();
    let mut logins = serde_json::Map::new();
    for (route, app) in routes() {
        cards.insert(route.into(), an_hour(&card, route, &app, at).await);
        choices.insert(route.into(), other_choices(&card, route, &app, at).await);
        older.insert(route.into(), older_app(&card, route, &app).await);
        let last_hour = NOW + 23 * HOUR_MS + 30 * MINUTE_MS;
        let login = an_hour(&login_card(), route, &app, last_hour).await;
        logins.insert(route.into(), login);
    }
    write("key-card.json", cards.into());
    write("key-card-other-choices.json", choices.into());
    write("app-without-the-feature.json", older.into());
    write("login-card-in-its-last-hour.json", logins.into());
    write("time-refusals.json", times().await);
    write("answer-refusals.json", answer_refusals().await);
    write("filing-refusals.json", filing_refusals().await);
    files
}

/// Two devices allow the hour at the same moment, and the winner never sees its reply.
/// Returns the replies, those of the same answers sent again, what the vault reads and
/// every record that waits to be published.
#[allow(dead_code)]
pub async fn two_yeses_at_once() -> ([Value; 2], [Value; 2], Value, Vec<Value>) {
    let card = key_card();
    let (phone, desktop) = (operator(), local_desktop());
    let f = vault_fixture().await;
    let id = f.request(&vault(), card.filing.clone()).await;
    let now = NOW + 5 * MINUTE_MS;
    f.clock.set(now);
    let from_phone = card.hour(&id, now, key("paired-phone"));
    let from_desktop = card.hour(&id, now - 1000, key("local-desktop"));
    let answer = |params: &Value, app| capture(&f, app, "consent.answer", params.clone());
    let (one, two) = tokio::join!(answer(&from_phone, &phone), answer(&from_desktop, &desktop));
    f.clock.set(now + MINUTE_MS);
    let again = [
        answer(&from_phone, &phone).await,
        answer(&from_desktop, &desktop).await,
    ];
    let vault_reads = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    let waiting = f
        .sql()
        .prepare("SELECT container FROM grant_card_outbox")
        .unwrap()
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|container| serde_json::from_slice(&container.unwrap()).unwrap())
        .collect();
    ([one, two], again, vault_reads, waiting)
}
