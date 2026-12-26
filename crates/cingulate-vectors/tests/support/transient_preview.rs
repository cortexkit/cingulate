//! Served samples for temporary previews on generic consent cards, recorded
//! from the real handler: filing, marker-only reads, `consent.preview_open`,
//! answers with and without challenges, settlement, restart and sizes.

use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use ck_cingulate::{Resolver, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    support::{app_body, owner, Fixture, NOW},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "transient-preview-v1";
pub const FEATURE: &str = "transient-preview";
const PHONE: &str = "11111111111111111111111111111111";
const DESKTOP: &str = "22222222222222222222222222222222";
const SECOND_PHONE: &str = "33333333333333333333333333333333";
pub const LABEL: &str = "Draft";
/// Non-ASCII characters, line breaks, tabs and quotes, all kept as filed.
pub const TEXT: &str = "To: \"Zoë Example\" <zoe@example.com>\nSubject: Café on Friday\n\n\tHi Zoë,\n\tSee you at \"Le Café\" — 10:00 ☕\n\t— Ana\n";
pub const TEXT_LIMIT: usize = 81_920;

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "ignored"),
    )
    .with_principal(principal)
}

fn paired(class: &str, device: &str) -> Stamp {
    Stamp::from_bind(&bind(
        &format!("fed-{class}:{device}"),
        Principal::Reserved {
            module_id: "callosum".into(),
        },
    ))
}

pub fn phone() -> Stamp {
    paired("phone", PHONE)
}

pub fn paired_desktop() -> Stamp {
    paired("app", DESKTOP)
}

pub fn second_phone() -> Stamp {
    paired("phone", SECOND_PHONE)
}

pub fn local_desktop() -> Stamp {
    Stamp::from_bind(&bind("desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))),
    ))
}

/// The challenge for the `n`th open in a sample: SHA-256 of a fixed phrase,
/// so recorded challenges are reproducible. Production challenges come from
/// the operating system's random source; this replaces it only in samples.
pub fn sample_challenge(n: u64) -> [u8; 32] {
    Sha256::digest(format!("transient-preview-v1 sample challenge {n}")).into()
}

fn seed(f: &Fixture) {
    let opens = Arc::new(AtomicU64::new(0));
    f.handler.set_preview_challenge_source(Arc::new(move || {
        sample_challenge(opens.fetch_add(1, Ordering::SeqCst) + 1)
    }));
}

/// Apply the fixed change-log instance and preview challenge these samples record.
pub(crate) fn prepare(f: Fixture) -> Fixture {
    f.pin_store_instance(INSTANCE);
    seed(&f);
    f
}

pub(crate) async fn fixture() -> Fixture {
    prepare(Fixture::open(Some("m1")).await)
}

/// Same scratch store as [`fixture`], using the caller's resolver for the stamped agent's display name.
pub(crate) async fn fixture_with(resolver: Arc<dyn Resolver>) -> Fixture {
    prepare(
        Fixture::open_with_resolver(Some("m1"), cingulate_store::CHANGE_LOG_ROWS, resolver).await,
    )
}

pub fn digest(label: &str, text: &str) -> String {
    let canonical = serde_jcs::to_vec(&json!({"label": label, "text": text})).unwrap();
    format!("{:x}", Sha256::digest(canonical))
}

pub fn filing(label: &str, text: &str) -> Value {
    let mut body = app_body();
    body["title"] = json!("Create a Mail draft");
    body["prompt"] = json!("Create this draft in Mail once?");
    body["options"] = json!([
        {"id": "create_once", "label": "Create draft once", "effect": "grant"},
        {"id": "deny", "label": "Don't allow", "effect": "decline"},
    ]);
    body["scope"] = json!({"operation": "mail.draft"});
    body["target"] = json!({"kind": "app", "label": "Mail"});
    body["facts"] =
        json!([{"label": "Sync", "value": "Mail may sync the draft to the mail account"}]);
    body["transient_preview"] = json!({"label": label, "text": text});
    body
}

fn features() -> Value {
    json!([FEATURE])
}

async fn capture(f: &Fixture, route: &str, stamp: &Stamp, method: &str, params: Value) -> Value {
    // These samples were recorded before answer-uptime/v1, so requester reads
    // of answered cards are compared without `answered_uptime_ms`.
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result": crate::support::historical_reply(result)}),
        Err(error) => json!({"error": error}),
    };
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

fn result(case: &Value) -> &Value {
    &case["reply"]["result"]
}

fn refused(case: &Value, code: &str) {
    assert_eq!(case["reply"]["error"]["code"], code, "{case}");
}

fn answer_refused(case: &Value, code: &str) {
    assert_eq!(result(case)["ok"], false, "{case}");
    assert_eq!(result(case)["code"], code, "{case}");
}

async fn file(f: &Fixture, body: Value) -> (Value, String) {
    let case = capture(f, "requester", &owner(), "consent.request", body).await;
    let id = result(&case)["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{case}"))
        .to_owned();
    (case, id)
}

fn get(id: &str) -> Value {
    json!({"elicitationId": id, "clientFeatures": features()})
}

fn answer(id: &str, choice: &str, challenge: Option<&Value>) -> Value {
    let mut params = json!({"elicitationId": id, "choiceId": choice, "clientFeatures": features()});
    if let Some(challenge) = challenge {
        params["previewChallenge"] = challenge.clone();
    }
    params
}

async fn open(f: &Fixture, route: &str, stamp: &Stamp, id: &str) -> (Value, Value) {
    let case = capture(f, route, stamp, "consent.preview_open", get(id)).await;
    let challenge = result(&case)["challenge"].clone();
    assert!(challenge.is_string(), "{case}");
    (case, challenge)
}

async fn requester_get(f: &Fixture, id: &str) -> Value {
    capture(
        f,
        "requester",
        &owner(),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await
}

fn marker(bytes: usize) -> Value {
    json!({"label": LABEL, "bytes": bytes})
}

/// List, get and watch on one route, then open, approve with the challenge,
/// and decline a second card without one.
async fn route_walkthrough(route: &str, stamp: Stamp) -> Value {
    let f = fixture().await;
    let watch_params = json!({"clientFeatures": features()});
    let mut watch = Watch::open(&f.handler, &stamp, watch_params.clone());
    let reread = watch.next_value().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let changed = watch.next_value().await;
    assert_eq!(changed["card"]["transientPreview"], marker(TEXT.len()));
    watch.unsubscribe();
    let list = capture(
        &f,
        route,
        &stamp,
        "consent.list_pending",
        json!({"clientFeatures": features()}),
    )
    .await;
    let get_case = capture(&f, route, &stamp, "consent.get", get(&id)).await;
    assert_eq!(result(&get_case)["transientPreview"], marker(TEXT.len()));
    assert_eq!(result(&list)["records"][0], *result(&get_case));
    assert!(result(&get_case).get("previewDigest").is_none());
    let (open_case, challenge) = open(&f, route, &stamp, &id).await;
    assert_eq!(result(&open_case)["text"], TEXT);
    let approve = capture(
        &f,
        route,
        &stamp,
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    assert_eq!(result(&approve)["ok"], true, "{approve}");
    let requester = requester_get(&f, &id).await;
    assert_eq!(result(&requester)["preview_digest"], digest(LABEL, TEXT));
    let (decline_file, declined) = file(&f, filing(LABEL, TEXT)).await;
    let decline = capture(
        &f,
        route,
        &stamp,
        "consent.answer",
        answer(&declined, "deny", None),
    )
    .await;
    assert_eq!(result(&decline)["ok"], true, "{decline}");
    json!({
        "file": file_case,
        "watch": {"route": route, "params": watch_params, "items": [reread, changed]},
        "list": list,
        "get": get_case,
        "preview_open": open_case,
        "approve": approve,
        "requester_get": requester,
        "decline_file": decline_file,
        "decline": decline,
    })
}

async fn approve_refusals() -> Value {
    let f = fixture().await;
    let (file_a, a) = file(&f, filing(LABEL, TEXT)).await;
    let (file_b, b) = file(&f, filing(LABEL, TEXT)).await;
    let (open_a, phone_a) = open(&f, "phone", &phone(), &a).await;
    let (open_b, phone_b) = open(&f, "phone", &phone(), &b).await;
    let (open_desktop, desktop_a) = open(&f, "paired_desktop", &paired_desktop(), &a).await;
    let without = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&a, "create_once", None),
    )
    .await;
    answer_refused(&without, "elicitation_preview_required");
    let other_card = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&a, "create_once", Some(&phone_b)),
    )
    .await;
    answer_refused(&other_card, "elicitation_card_changed");
    let other_device = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&a, "create_once", Some(&desktop_a)),
    )
    .await;
    answer_refused(&other_device, "elicitation_card_changed");
    let decline_with_challenge = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&a, "deny", Some(&phone_a)),
    )
    .await;
    refused(&decline_with_challenge, "elicitation_invalid_answer");

    // A refile with the same preview keeps the card and its live challenge.
    let mut deduped = filing(LABEL, TEXT);
    deduped["dedup_key"] = json!("draft-review-7");
    let (file_c, c) = file(&f, deduped.clone()).await;
    let (open_c, phone_c) = open(&f, "phone", &phone(), &c).await;
    let (refile_same, same) = file(&f, deduped.clone()).await;
    assert_eq!(same, c);
    let approve_after_same = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&c, "create_once", Some(&phone_c)),
    )
    .await;
    assert_eq!(
        result(&approve_after_same)["ok"],
        true,
        "{approve_after_same}"
    );

    // A refile with a different preview withdraws the card and files a new one.
    let (file_d, d) = file(&f, deduped.clone()).await;
    let (_, phone_d) = open(&f, "phone", &phone(), &d).await;
    let mut changed = deduped;
    changed["transient_preview"]["text"] = json!(format!("{TEXT}P.S. Bring the plans.\n"));
    let (refile_changed, e) = file(&f, changed).await;
    assert_ne!(e, d);
    let old_challenge_on_new = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&e, "create_once", Some(&phone_d)),
    )
    .await;
    answer_refused(&old_challenge_on_new, "elicitation_card_changed");
    let replaced = requester_get(&f, &d).await;
    assert_eq!(result(&replaced)["state"], "withdrawn");

    // After expiry the card is settled; the challenge was dropped with it.
    f.clock.set(NOW + 60_000);
    let after_expiry = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&a, "create_once", Some(&phone_a)),
    )
    .await;
    answer_refused(&after_expiry, "conflict");
    let open_after_expiry = capture(&f, "phone", &phone(), "consent.preview_open", get(&a)).await;
    refused(&open_after_expiry, "elicitation_not_pending");
    json!({
        "file_a": file_a, "file_b": file_b,
        "open_a": open_a, "open_b": open_b, "open_a_paired_desktop": open_desktop,
        "without_challenge": without,
        "another_cards_challenge": other_card,
        "another_devices_challenge": other_device,
        "decline_with_challenge": decline_with_challenge,
        "file_c": file_c, "open_c": open_c, "refile_same_text": refile_same,
        "approve_after_same_text_refile": approve_after_same,
        "file_d": file_d, "refile_changed_text": refile_changed,
        "replaced_card_requester_get": replaced,
        "replaced_cards_challenge_on_new_card": old_challenge_on_new,
        "approve_after_expiry": after_expiry,
        "open_after_expiry": open_after_expiry,
    })
}

async fn restart() -> Value {
    let mut f = fixture().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let (open_case, challenge) = open(&f, "phone", &phone(), &id).await;
    let pending_requester_get = requester_get(&f, &id).await;
    f.restart(Some("m1")).await;
    seed(&f);
    let requester = requester_get(&f, &id).await;
    assert_eq!(
        result(&requester)["withdrawn_reason"],
        "preview_unavailable"
    );
    let operator_get = capture(&f, "phone", &phone(), "consent.get", get(&id)).await;
    assert!(result(&operator_get).get("withdrawnReason").is_none());
    let approve = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    answer_refused(&approve, "conflict");
    let reopen = capture(&f, "phone", &phone(), "consent.preview_open", get(&id)).await;
    refused(&reopen, "elicitation_not_pending");
    let notices = f.queued_notices();
    let purposes: Vec<_> = notices
        .iter()
        .map(|notice| notice["purpose"].as_str().unwrap())
        .collect();
    assert_eq!(purposes, ["escalated", "withdrawn"]);
    json!({
        "file": file_case,
        "preview_open": open_case,
        "requester_get_before_restart": pending_requester_get,
        "requester_get_after_restart": requester,
        "get_after_restart": operator_get,
        "approve_after_restart": approve,
        "preview_open_after_restart": reopen,
    })
}

async fn two_devices() -> Value {
    let f = fixture().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let (open_phone, phone_challenge) = open(&f, "phone", &phone(), &id).await;
    let (open_desktop, desktop_challenge) =
        open(&f, "paired_desktop", &paired_desktop(), &id).await;
    let (reopen_phone, phone_again) = open(&f, "phone", &phone(), &id).await;
    assert_ne!(phone_again, phone_challenge);
    let replaced = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&phone_challenge)),
    )
    .await;
    answer_refused(&replaced, "elicitation_card_changed");
    let second = capture(
        &f,
        "second_phone",
        &second_phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&phone_again)),
    )
    .await;
    answer_refused(&second, "elicitation_card_changed");
    let approve = capture(
        &f,
        "paired_desktop",
        &paired_desktop(),
        "consent.answer",
        answer(&id, "create_once", Some(&desktop_challenge)),
    )
    .await;
    assert_eq!(result(&approve)["ok"], true);
    let phone_repeat = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&phone_again)),
    )
    .await;
    assert_eq!(result(&phone_repeat)["alreadyAnswered"], true);
    json!({
        "file": file_case,
        "phone_open": open_phone,
        "paired_desktop_open": open_desktop,
        "phone_reopen": reopen_phone,
        "phone_replaced_challenge": replaced,
        "second_phone_with_phones_challenge": second,
        "paired_desktop_approve": approve,
        "phone_repeat_after_settlement": phone_repeat,
    })
}

async fn old_reader() -> Value {
    let f = fixture().await;
    let old = json!({"clientFeatures": ["option-group"]});
    let mut watch = Watch::open(&f.handler, &phone(), old.clone());
    let reread = watch.next_value().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let list = capture(&f, "phone", &phone(), "consent.list_pending", old.clone()).await;
    assert_eq!(result(&list)["records"], json!([]));
    let get_case = capture(
        &f,
        "phone",
        &phone(),
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": ["option-group"]}),
    )
    .await;
    refused(&get_case, "elicitation_not_found");
    let answer_case = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "deny", "clientFeatures": ["option-group"]}),
    )
    .await;
    refused(&answer_case, "elicitation_transient_preview_required");
    let open_case = capture(
        &f,
        "phone",
        &phone(),
        "consent.preview_open",
        json!({"elicitationId": id, "clientFeatures": ["option-group"]}),
    )
    .await;
    refused(&open_case, "elicitation_transient_preview_required");
    let mut later = app_body();
    later["title"] = json!("A card without a preview");
    let (later_file, later_id) = file(&f, later).await;
    let changed = watch.next_value().await;
    assert_eq!(changed["card"]["elicitationId"], later_id);
    watch.unsubscribe();
    json!({
        "file": file_case,
        "list": list,
        "get": get_case,
        "answer": answer_case,
        "preview_open": open_case,
        "later_file": later_file,
        "watch": {"route": "phone", "params": old, "items": [reread, changed]},
    })
}

async fn settled_reads() -> Value {
    let f = fixture().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let (open_case, challenge) = open(&f, "phone", &phone(), &id).await;
    let approve = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    let get_case = capture(&f, "phone", &phone(), "consent.get", get(&id)).await;
    assert!(result(&get_case).get("transientPreview").is_none());
    let list = capture(
        &f,
        "phone",
        &phone(),
        "consent.list_pending",
        json!({"clientFeatures": features()}),
    )
    .await;
    let reopen = capture(&f, "phone", &phone(), "consent.preview_open", get(&id)).await;
    refused(&reopen, "elicitation_not_pending");
    let repeat = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    assert_eq!(result(&repeat)["alreadyAnswered"], true);
    let different = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "deny", None),
    )
    .await;
    answer_refused(&different, "conflict");
    json!({
        "file": file_case,
        "preview_open": open_case,
        "approve": approve,
        "get": get_case,
        "list": list,
        "preview_open_after_settlement": reopen,
        "lost_reply_repeat": repeat,
        "different_choice": different,
    })
}

async fn requester_reads() -> Value {
    let f = fixture().await;
    let (file_case, id) = file(&f, filing(LABEL, TEXT)).await;
    let pending = requester_get(&f, &id).await;
    let await_case = capture(
        &f,
        "requester",
        &owner(),
        "consent.await",
        json!({"elicitation_id": id, "timeout_ms": 0}),
    )
    .await;
    let (_, challenge) = open(&f, "phone", &phone(), &id).await;
    capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    let settled = requester_get(&f, &id).await;
    let answers = capture(
        &f,
        "requester",
        &owner(),
        "consent.answers",
        json!({"since": 0}),
    )
    .await;
    for case in [&pending, &await_case, &settled, &answers] {
        assert!(!case.to_string().contains("Café"), "{case}");
    }
    json!({
        "file": file_case,
        "get_pending": pending,
        "await_pending": await_case,
        "get_answered": settled,
        "answers": answers,
    })
}

async fn filing_refusals() -> Value {
    let f = fixture().await;
    let mut cases = serde_json::Map::new();
    let mut both = filing(LABEL, TEXT);
    both["preview"] = json!({"label": LABEL, "text": TEXT});
    let mut digest_member = filing(LABEL, TEXT);
    digest_member["preview_digest"] = json!(digest(LABEL, TEXT));
    for (name, body) in [
        ("empty_text", filing(LABEL, "")),
        ("over_size", filing(LABEL, &"x".repeat(TEXT_LIMIT + 1))),
        ("long_label", filing(&"L".repeat(121), TEXT)),
        ("with_preview", both),
        ("with_preview_digest", digest_member),
    ] {
        let case = capture(&f, "requester", &owner(), "consent.request", body).await;
        refused(&case, "elicitation_invalid_request");
        let mut case = case;
        // The over-size request is 80 KiB of one letter; record its shape.
        if name == "over_size" {
            case["params"]["transient_preview"]["text"] =
                json!(format!("<{} bytes of \"x\">", TEXT_LIMIT + 1));
        }
        cases.insert(name.into(), case);
    }
    Value::Object(cases)
}

/// A text cut to exactly 80 KiB that says so at its start.
pub fn cut_text() -> String {
    let mut text = String::from("Showing the first 80 KiB of 210 KiB\n\n");
    let line = "Line of the full content, cut at the size limit.\n";
    while text.len() + line.len() <= TEXT_LIMIT {
        text.push_str(line);
    }
    text.push_str(&"x".repeat(TEXT_LIMIT - text.len()));
    text
}

/// 50 addresses of 254 bytes, a 200-character subject of four-byte
/// characters, and a body that fills the rest of 80 KiB with characters JSON
/// must escape.
pub fn mail_text() -> String {
    let addresses: Vec<String> = (0..50)
        .map(|i| {
            let address = format!(
                "{i:0>64}@{}.{}.{}.example.com",
                "a".repeat(60),
                "b".repeat(60),
                "c".repeat(55)
            );
            assert_eq!(address.len(), 254);
            address
        })
        .collect();
    let subject: String = ['😀', '📧', '🌍', '🎉'].iter().cycle().take(200).collect();
    assert_eq!(subject.chars().count(), 200);
    assert_eq!(subject.len(), 800);
    let mut text = format!("To: {}\nSubject: {subject}\n\n", addresses.join(", "));
    let line = "\t\"Quoted\" \\ text\twith tabs\n";
    while text.len() + line.len() <= TEXT_LIMIT {
        text.push_str(line);
    }
    text.push_str(&"x".repeat(TEXT_LIMIT - text.len()));
    assert_eq!(text.len(), TEXT_LIMIT);
    text
}

async fn full_size(text: String) -> Value {
    let f = fixture().await;
    let (file_case, id) = file(&f, filing(LABEL, &text)).await;
    let get_case = capture(&f, "phone", &phone(), "consent.get", get(&id)).await;
    assert_eq!(result(&get_case)["transientPreview"], marker(TEXT_LIMIT));
    let (open_case, challenge) = open(&f, "phone", &phone(), &id).await;
    assert_eq!(result(&open_case)["text"], text);
    let approve = capture(
        &f,
        "phone",
        &phone(),
        "consent.answer",
        answer(&id, "create_once", Some(&challenge)),
    )
    .await;
    assert_eq!(result(&approve)["ok"], true);
    let requester = requester_get(&f, &id).await;
    assert_eq!(result(&requester)["preview_digest"], digest(LABEL, &text));
    json!({
        "text_bytes": text.len(),
        "text_json_bytes": serde_json::to_string(&text).unwrap().len(),
        "file": file_case,
        "get": get_case,
        "preview_open": open_case,
        "approve": approve,
        "requester_get": requester,
    })
}

fn pretty(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}

/// Every sample file except README.md and SHA256SUMS.
pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (name, value) in [
        ("phone.json", route_walkthrough("phone", phone()).await),
        (
            "paired-desktop.json",
            route_walkthrough("paired_desktop", paired_desktop()).await,
        ),
        (
            "local-desktop.json",
            route_walkthrough("local_desktop", local_desktop()).await,
        ),
        ("approve-refusals.json", approve_refusals().await),
        ("restart.json", restart().await),
        ("two-devices.json", two_devices().await),
        ("old-reader.json", old_reader().await),
        ("settled-reads.json", settled_reads().await),
        ("requester-reads.json", requester_reads().await),
        ("filing-refusals.json", filing_refusals().await),
        ("cut-notice.json", full_size(cut_text()).await),
        ("mail-sized.json", full_size(mail_text()).await),
    ] {
        files.insert(name.to_owned(), pretty(&value));
    }
    files
}
