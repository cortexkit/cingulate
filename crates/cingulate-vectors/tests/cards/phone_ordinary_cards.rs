use crate::phone_ordinary_cards;
use crate::support;

use std::{collections::BTreeSet, fs};

use serde_json::Value;

const THIS_DEVICE: &str = "11111111111111111111111111111111";
const OTHER_DEVICE: &str = "22222222222222222222222222222222";

#[tokio::test(flavor = "current_thread")]
async fn phone_ordinary_cards_regenerate_byte_for_byte() {
    let root = support::corpus(phone_ordinary_cards::CORPUS);
    let files = phone_ordinary_cards::generate().await;
    let actual: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        files.keys().cloned().collect::<BTreeSet<_>>(),
        "corpus file coverage"
    );
    for (name, bytes) in files {
        let recorded = fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(recorded, bytes, "{name} differs from the live handler");
    }
}

/// Partition a file's steps by their contiguous `story` runs so tests look up
/// steps by story name and no unlabeled or repeated story run slips through.
fn story_groups(steps: &[Value]) -> Vec<(String, Vec<&Value>)> {
    let mut groups: Vec<(String, Vec<&Value>)> = Vec::new();
    for step in steps {
        let name = step["story"]
            .as_str()
            .unwrap_or_else(|| panic!("step has a string story: {step}"))
            .to_owned();
        assert!(!name.is_empty(), "story name must not be empty");
        if let Some((last, items)) = groups.last_mut() {
            if *last == name {
                items.push(step);
                continue;
            }
        }
        assert!(
            !groups.iter().any(|(seen, _)| *seen == name),
            "story {name} appears in more than one run"
        );
        groups.push((name, vec![step]));
    }
    groups
}

fn assert_story_order(groups: &[(String, Vec<&Value>)], expected: &[&str]) {
    let names: Vec<&str> = groups.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, expected, "story names and order in file");
}

fn named<'a>(
    groups: &'a [(String, Vec<&'a Value>)],
    name: &str,
    expected_len: usize,
) -> &'a [&'a Value] {
    if let Some((_, items)) = groups.iter().find(|(story, _)| story == name) {
        assert_eq!(items.len(), expected_len, "step count for story {name}");
        return items.as_slice();
    }
    panic!("story {name} not found");
}

fn reply_at<'a>(steps: &[&'a Value], index: usize, route: &str, method: &str) -> &'a Value {
    let step = steps[index];
    assert_eq!(step["route"], route, "step {index} route");
    assert_eq!(
        step["request"]["method"], method,
        "step {index} request method"
    );
    assert!(step["clockMs"].is_i64(), "step {index} clockMs");
    &step["reply"]
}

fn result(reply: &Value) -> &Value {
    assert!(
        reply.get("result").is_some() && reply.get("code").is_none(),
        "expected a result envelope, got transport refusal {reply}"
    );
    &reply["result"]
}

fn transport_refusal(reply: &Value, code: &str) {
    assert!(
        reply.get("result").is_none(),
        "{code} must be a transport error, not a result: {reply}"
    );
    assert_eq!(reply["code"], code, "transport refusal code in {reply}");
    assert!(reply["message"].is_string(), "refusal message in {reply}");
}

fn filed_id(reply: &Value) -> &str {
    result(reply)["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing id missing in {reply}"))
}

fn ok_answer<'a>(reply: &'a Value, already: bool, choice: &str) -> &'a Value {
    let res = result(reply);
    assert_eq!(res["ok"], true, "expected ok answer: {res}");
    assert_eq!(
        res["alreadyAnswered"], already,
        "alreadyAnswered flag: {res}"
    );
    let card = &res["elicitation"];
    assert_eq!(card["state"], "answered", "answered state: {card}");
    assert_eq!(
        card["answeredChoiceId"], choice,
        "committed choice on card: {card}"
    );
    card
}

fn result_refusal<'a>(reply: &'a Value, code: &str, state: &str) -> &'a Value {
    let res = result(reply);
    assert_eq!(res["ok"], false, "expected refused result: {res}");
    assert_eq!(res["code"], code, "refusal code in {res}");
    assert!(
        res.get("alreadyAnswered").is_none(),
        "alreadyAnswered must be omitted on refusal: {res}"
    );
    let card = &res["elicitation"];
    assert!(card.is_object(), "refusal carries the current card: {res}");
    assert_eq!(card["state"], state, "card state in refusal: {card}");
    card
}

fn conflict<'a>(reply: &'a Value, state: &str) -> &'a Value {
    let card = result_refusal(reply, "conflict", state);
    assert!(
        card.get("answeredChoiceId").is_none() || state == "answered",
        "only an answered card holds a choice: {card}"
    );
    card
}

fn option_ids(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect()
}

fn record_with_id<'a>(reply: &'a Value, id: &str) -> &'a Value {
    result(reply)["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record| record["elicitationId"] == id)
        .unwrap_or_else(|| panic!("{id} missing from pending list {reply}"))
}

fn assert_consent(groups: &[(String, Vec<&Value>)]) {
    assert_story_order(
        groups,
        &[
            "allowed and read back",
            "declined",
            "presence check on approval",
            "the same answer twice",
            "answered by another device",
            "withdrawn then answered",
            "expired then answered",
            "changed content replaces the card",
            "same content refreshes expiry",
            "no-answer and every-computer text",
            "unknown id",
            "an unoffered choice",
        ],
    );
    let cerebellum = "requester_cerebellum";

    let s = named(groups, "allowed and read back", 5);
    let first = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    assert_eq!(first, "el_1");
    assert_eq!(s[0]["request"]["params"]["kind"], "consent");
    let listed = record_with_id(reply_at(s, 1, "phone", "consent.list_pending"), first);
    assert_eq!(
        result(&s[1]["reply"])["records"].as_array().unwrap().len(),
        1
    );
    assert_eq!(listed["state"], "pending");
    assert_eq!(listed["default"], "deny");
    assert_eq!(listed["onExpiry"], "deny");
    assert_eq!(listed["requesterLabel"], "reserved:cerebellum");
    assert_eq!(listed["requesterName"], "Browser and Computer Use");
    assert_eq!(listed["subject"]["label"], "Cedar");
    assert!(listed.get("requirePresence").is_none());
    let got = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(got, listed, "list and get show the same pending card");
    let answered = ok_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        false,
        "allow_once",
    );
    assert_eq!(answered["answeredDevice"], THIS_DEVICE);
    assert_eq!(answered["answeredAtMs"], s[3]["clockMs"]);
    assert!(answered.get("presence").is_none());
    let req_got = result(reply_at(s, 4, cerebellum, "consent.get"));
    assert_eq!(req_got["state"], "answered");
    assert_eq!(req_got["answered_choice_id"], "allow_once");
    assert_eq!(req_got["answered_device"], THIS_DEVICE);
    assert_eq!(req_got["answered_at_ms"], s[3]["clockMs"]);
    assert_eq!(req_got["answered_uptime_ms"], 123_456);

    // Declining sets v1 state "answered" with the decline choice id.
    let s = named(groups, "declined", 3);
    let declined = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let deny_card = ok_answer(reply_at(s, 1, "phone", "consent.answer"), false, "deny");
    assert_eq!(deny_card["elicitationId"], declined);
    let req_deny = result(reply_at(s, 2, cerebellum, "consent.get"));
    assert_eq!(req_deny["state"], "answered");
    assert_eq!(req_deny["answered_choice_id"], "deny");

    let s = named(groups, "presence check on approval", 6);
    assert_eq!(s[0]["request"]["params"]["require_presence"], true);
    let presence_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    assert_eq!(
        result(reply_at(s, 1, "phone", "consent.get"))["requirePresence"],
        true
    );
    assert!(s[2]["request"]["params"].get("userPresence").is_none());
    let unchecked = result_refusal(
        reply_at(s, 2, "phone", "consent.answer"),
        "elicitation_presence_required",
        "pending",
    );
    assert_eq!(unchecked["elicitationId"], presence_id);
    assert!(unchecked.get("answeredChoiceId").is_none());
    assert!(unchecked.get("presence").is_none());
    assert_eq!(s[3]["request"]["params"]["userPresence"], "verified");
    let verified = ok_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        false,
        "allow_once",
    );
    assert_eq!(verified["presence"], "verified");
    assert_eq!(verified["answeredDevice"], THIS_DEVICE);
    let second_presence = filed_id(reply_at(s, 4, cerebellum, "consent.request"));
    assert!(s[5]["request"]["params"].get("userPresence").is_none());
    let pres_deny = ok_answer(reply_at(s, 5, "phone", "consent.answer"), false, "deny");
    assert_eq!(pres_deny["elicitationId"], second_presence);
    assert!(pres_deny.get("presence").is_none());

    let s = named(groups, "the same answer twice", 4);
    let twice_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let first_card = ok_answer(
        reply_at(s, 1, "phone", "consent.answer"),
        false,
        "allow_once",
    );
    assert_eq!(first_card["elicitationId"], twice_id);
    let repeat = ok_answer(
        reply_at(s, 2, "phone", "consent.answer"),
        true,
        "allow_once",
    );
    assert_eq!(
        repeat, first_card,
        "idempotent retry returns the unchanged committed card"
    );
    let changed = conflict(reply_at(s, 3, "phone", "consent.answer"), "answered");
    assert_eq!(changed["answeredChoiceId"], "allow_once");

    let s = named(groups, "answered by another device", 3);
    filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    assert_eq!(s[1]["request"]["params"]["choiceId"], "allow_once");
    let by_other = ok_answer(
        reply_at(s, 1, "other_phone", "consent.answer"),
        false,
        "allow_once",
    );
    assert_eq!(by_other["answeredDevice"], OTHER_DEVICE);
    assert_eq!(s[2]["request"]["params"]["choiceId"], "deny");
    let second = conflict(reply_at(s, 2, "phone", "consent.answer"), "answered");
    assert_eq!(second["answeredChoiceId"], "allow_once");
    assert_eq!(second["answeredDevice"], OTHER_DEVICE);

    let s = named(groups, "withdrawn then answered", 3);
    let withdrawn_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let withdrawn_req = result(reply_at(s, 1, cerebellum, "consent.withdraw"));
    assert_eq!(withdrawn_req["elicitation_id"], withdrawn_id);
    assert_eq!(withdrawn_req["state"], "withdrawn");
    assert!(withdrawn_req.get("answered_choice_id").is_none());
    let withdrawn = conflict(reply_at(s, 2, "phone", "consent.answer"), "withdrawn");
    assert_eq!(withdrawn["elicitationId"], withdrawn_id);
    assert!(withdrawn.get("answeredChoiceId").is_none());
    assert!(withdrawn.get("answeredDevice").is_none());

    let s = named(groups, "expired then answered", 4);
    let expiring_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    assert_eq!(
        s[1]["clockMs"], 1_800_000_030_000_i64,
        "clock at exact deadline"
    );
    let expired = conflict(reply_at(s, 1, "phone", "consent.answer"), "expired");
    assert_eq!(expired["elicitationId"], expiring_id);
    assert_eq!(expired["answeredAtMs"], expired["expiresAtMs"]);
    assert!(expired.get("answeredChoiceId").is_none());
    assert!(expired.get("answeredDevice").is_none());
    let exp_got = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(exp_got["state"], "expired");
    assert!(exp_got.get("answeredChoiceId").is_none());
    let exp_req = result(reply_at(s, 3, cerebellum, "consent.get"));
    assert_eq!(exp_req["state"], "expired");
    assert_eq!(exp_req["on_expiry"], "deny");
    assert!(exp_req.get("answered_choice_id").is_none());

    let s = named(groups, "changed content replaces the card", 6);
    let old_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let new_id = filed_id(reply_at(s, 1, cerebellum, "consent.request"));
    assert_ne!(
        old_id, new_id,
        "changed title under one dedup_key must file a new card id"
    );
    assert_ne!(
        s[0]["request"]["params"]["title"], s[1]["request"]["params"]["title"],
        "the title changed between the two filings"
    );
    assert_eq!(
        s[0]["request"]["params"]["dedup_key"], s[1]["request"]["params"]["dedup_key"],
        "dedup_key stayed the same"
    );
    let mut first_params = s[0]["request"]["params"].clone();
    let mut second_params = s[1]["request"]["params"].clone();
    first_params["title"] = Value::Null;
    second_params["title"] = Value::Null;
    assert_eq!(
        first_params, second_params,
        "title alone is the changed content"
    );
    let old_card = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(old_card["elicitationId"], old_id);
    assert_eq!(old_card["state"], "withdrawn");
    assert!(old_card.get("answeredChoiceId").is_none());
    let list = result(reply_at(s, 3, "phone", "consent.list_pending"));
    assert_eq!(
        list["records"].as_array().unwrap().len(),
        1,
        "only the replacement card is pending"
    );
    assert_eq!(list["records"][0]["elicitationId"], new_id);
    assert_eq!(list["records"][0]["state"], "pending");
    let old_answer = conflict(reply_at(s, 4, "phone", "consent.answer"), "withdrawn");
    assert_eq!(old_answer["elicitationId"], old_id);
    let new_card = result(reply_at(s, 5, "phone", "consent.get"));
    assert_eq!(new_card["elicitationId"], new_id);
    assert_eq!(new_card["state"], "pending");

    let s = named(groups, "same content refreshes expiry", 4);
    let refresh_first_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let before = result(reply_at(s, 1, "phone", "consent.get"));
    assert_eq!(before["elicitationId"], refresh_first_id);
    assert_eq!(
        s[2]["request"]["params"]["dedup_key"],
        s[0]["request"]["params"]["dedup_key"]
    );
    assert_eq!(
        s[2]["request"]["params"]["title"],
        s[0]["request"]["params"]["title"]
    );
    let refresh_second_id = filed_id(reply_at(s, 2, cerebellum, "consent.request"));
    assert_eq!(
        refresh_second_id, refresh_first_id,
        "identical content keeps the card id"
    );
    let after = result(reply_at(s, 3, "phone", "consent.get"));
    assert_eq!(after["elicitationId"], refresh_first_id);
    assert_eq!(after["state"], "pending");
    assert_eq!(after["createdAtMs"], before["createdAtMs"]);
    assert_eq!(
        after["expiresAtMs"].as_i64().unwrap(),
        before["expiresAtMs"].as_i64().unwrap() + 120_000,
        "expiresAtMs moves later by the longer lifetime"
    );

    let s = named(groups, "no-answer and every-computer text", 5);
    let no_answer_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    let no_answer_card = result(reply_at(s, 1, "phone", "consent.get"));
    assert_eq!(
        no_answer_card["noAnswer"],
        "If you don't answer, the dashboard stays closed."
    );
    assert_eq!(no_answer_card["default"], "deny");
    assert_eq!(no_answer_card["onExpiry"], "deny");
    let applies_id = filed_id(reply_at(s, 2, cerebellum, "consent.request"));
    let applies_card = result(reply_at(s, 3, "phone", "consent.get"));
    assert_eq!(applies_card["appliesTo"], "every_computer");
    assert_eq!(
        record_with_id(
            reply_at(s, 4, "phone", "consent.list_pending"),
            no_answer_id
        )["noAnswer"],
        no_answer_card["noAnswer"]
    );
    assert_eq!(
        record_with_id(reply_at(s, 4, "phone", "consent.list_pending"), applies_id)["appliesTo"],
        "every_computer"
    );

    let s = named(groups, "unknown id", 2);
    transport_refusal(
        reply_at(s, 0, "phone", "consent.get"),
        "elicitation_not_found",
    );
    let not_found = result(reply_at(s, 1, "phone", "consent.answer"));
    assert_eq!(not_found["ok"], false);
    assert_eq!(not_found["code"], "not_found");
    assert_eq!(not_found.as_object().unwrap().len(), 2, "{not_found}");

    let s = named(groups, "an unoffered choice", 3);
    let unoffered_id = filed_id(reply_at(s, 0, cerebellum, "consent.request"));
    assert_eq!(s[1]["request"]["params"]["choiceId"], "allow_always");
    assert!(!option_ids(result(&s[2]["reply"])).contains(&"allow_always"));
    transport_refusal(
        reply_at(s, 1, "phone", "consent.answer"),
        "elicitation_invalid_choice",
    );
    let still_open = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(still_open["elicitationId"], unoffered_id);
    assert_eq!(still_open["state"], "pending");
    assert!(still_open.get("answeredChoiceId").is_none());
}

fn assert_tool_answer(reply: &Value, choice: &str, id: &str) {
    let card = ok_answer(reply, false, choice);
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["kind"], "tool_permission");
    assert_eq!(card["answeredBy"], "user");
    assert_eq!(card["outcome"], choice);
    assert!(
        card.get("answeredDevice").is_none(),
        "permission phone cards omit device audit stamps: {card}"
    );
    if choice == "deny" {
        assert_eq!(card["code"], "access_declined");
    } else {
        assert!(card.get("code").is_none(), "{card}");
    }
}

fn assert_tool_requester(reply: &Value, outcome: &str) {
    let res = result(reply);
    assert_eq!(res["state"], "settled");
    assert_eq!(res["outcome"], outcome);
    assert_eq!(res["answered_by"], "user");
    assert!(res.get("answered_choice_id").is_none());
}

fn assert_tool_permission(groups: &[(String, Vec<&Value>)]) {
    assert_story_order(
        groups,
        &[
            "a fonso's three choices",
            "escalated by head with note",
            "still on head leg",
            "the same answer twice",
            "withdrawn then answered",
            "quick session choices",
            "presence check on approval",
        ],
    );
    let aft = "requester_aft";
    let worker = "requester_aft_worker";

    let s = named(groups, "a fonso's three choices", 12);
    for (file_at, get_at, answer_at, req_at, choice) in [
        (0, 1, 2, 3, "allow_once"),
        (4, 5, 6, 7, "allow_scope"),
        (8, 9, 10, 11, "deny"),
    ] {
        let id = filed_id(reply_at(s, file_at, aft, "consent.request"));
        assert_eq!(s[file_at]["request"]["params"]["kind"], "tool_permission");
        let get = result(reply_at(s, get_at, "phone", "consent.get"));
        assert_eq!(get["elicitationId"], id);
        assert_eq!(get["state"], "pending");
        assert_eq!(get["title"], "Fonso permission");
        assert_eq!(get["requesterLabel"], "reserved:aft");
        assert_eq!(get["requesterName"], "Agent Foundational Toolkit");
        assert_eq!(get["default"], "deny");
        let expected = if get.get("command").is_some() {
            &["allow_once", "deny"][..]
        } else {
            &["allow_once", "allow_scope", "deny"][..]
        };
        assert_eq!(option_ids(get), expected);
        assert!(get.get("expiresAtMs").is_none());
        assert_tool_answer(
            reply_at(s, answer_at, "phone", "consent.answer"),
            choice,
            id,
        );
        assert_tool_requester(reply_at(s, req_at, aft, "consent.get"), choice);
    }

    let s = named(groups, "escalated by head with note", 5);
    let esc_id = filed_id(reply_at(s, 0, worker, "consent.request"));
    let relay = result(reply_at(s, 1, "head_relay", "consent.answer"));
    assert_eq!(relay["ok"], true);
    assert_eq!(relay["elicitation"]["state"], "pending:user");
    let esc_get = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(esc_get["title"], "Worker permission");
    assert_eq!(
        esc_get["escalationNote"],
        "River needs the seed inventory for the spring plan"
    );
    assert!(esc_get["facts"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!({
            "label": "Fonso's note",
            "value": "River needs the seed inventory for the spring plan"
        })));
    assert_eq!(esc_get["subject"]["label"], "Cedar");
    assert_eq!(esc_get["subject"]["viaWorker"], true);
    assert!(esc_get["prompt"]
        .as_str()
        .unwrap()
        .starts_with("River wants"));
    assert!(!option_ids(esc_get).contains(&"escalate"));
    assert_tool_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        "allow_once",
        esc_id,
    );
    assert_tool_requester(reply_at(s, 4, worker, "consent.get"), "allow_once");

    let s = named(groups, "still on head leg", 4);
    let head_id = filed_id(reply_at(s, 0, worker, "consent.request"));
    transport_refusal(
        reply_at(s, 1, "phone", "consent.get"),
        "elicitation_not_found",
    );
    let wrong_leg = result(reply_at(s, 2, "phone", "consent.answer"));
    assert_eq!(wrong_leg["ok"], false);
    assert_eq!(wrong_leg["code"], "access_wrong_leg");
    assert_eq!(wrong_leg.as_object().unwrap().len(), 2, "{wrong_leg}");
    let head_read = result(reply_at(s, 3, worker, "consent.get"));
    assert_eq!(head_read["state"], "pending:head");
    assert!(head_read.get("outcome").is_none());
    assert_eq!(head_id, head_read["elicitation_id"]);

    let s = named(groups, "the same answer twice", 3);
    let repeat_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_tool_answer(
        reply_at(s, 1, "phone", "consent.answer"),
        "allow_once",
        repeat_id,
    );
    let repeat_conflict = conflict(reply_at(s, 2, "phone", "consent.answer"), "answered");
    assert_eq!(repeat_conflict["answeredChoiceId"], "allow_once");
    assert_eq!(repeat_conflict["answeredBy"], "user");

    let s = named(groups, "withdrawn then answered", 3);
    let withdrawn_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    let w = result(reply_at(s, 1, aft, "consent.withdraw"));
    assert_eq!(w["state"], "refused:access_withdrawn");
    assert_eq!(w["outcome"], "access_withdrawn");
    let withdrawn_card = conflict(reply_at(s, 2, "phone", "consent.answer"), "withdrawn");
    assert_eq!(withdrawn_card["elicitationId"], withdrawn_id);
    assert!(withdrawn_card.get("answeredChoiceId").is_none());
    assert!(withdrawn_card.get("answeredBy").is_none());

    let s = named(groups, "quick session choices", 4);
    let quick_id = filed_id(reply_at(s, 0, "requester_aft_quick", "consent.request"));
    let quick_get = result(reply_at(s, 1, "phone", "consent.get"));
    assert_eq!(quick_get["title"], "Session permission");
    assert!(quick_get["prompt"]
        .as_str()
        .unwrap()
        .contains("A quick session"));
    assert_eq!(option_ids(quick_get), ["allow_once", "deny"]);
    let not_offered = result_refusal(
        reply_at(s, 2, "phone", "consent.answer"),
        "elicitation_choice_not_offered",
        "pending",
    );
    assert_eq!(option_ids(not_offered), ["allow_once", "deny"]);
    assert_tool_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        "allow_once",
        quick_id,
    );

    let s = named(groups, "presence check on approval", 4);
    let pres_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_eq!(
        result(reply_at(s, 1, "phone", "consent.get"))["requirePresence"],
        true
    );
    result_refusal(
        reply_at(s, 2, "phone", "consent.answer"),
        "elicitation_presence_required",
        "pending",
    );
    let pres_ok = ok_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        false,
        "allow_once",
    );
    assert_eq!(pres_ok["elicitationId"], pres_id);
    assert_eq!(pres_ok["presence"], "verified");
    assert_eq!(pres_ok["answeredBy"], "user");
}

fn assert_macos_permission(groups: &[(String, Vec<&Value>)]) {
    assert_story_order(groups, &["informational card lifecycle"]);
    let s = named(groups, "informational card lifecycle", 7);
    let aft = "requester_aft";
    let id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_eq!(s[0]["request"]["params"]["kind"], "macos_permission");

    let list = result(reply_at(s, 1, "phone", "consent.list_pending"));
    assert_eq!(list["records"].as_array().unwrap().len(), 1);
    let listed = &list["records"][0];
    assert_eq!(listed["kind"], "macos_permission");
    assert_eq!(listed["state"], "pending");
    assert_eq!(option_ids(listed), Vec::<&str>::new());
    assert!(listed.get("default").is_none());

    let got = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(got, listed);
    assert_eq!(got["program"], "Cedar Sync");

    let refused = result_refusal(
        reply_at(s, 3, "phone", "consent.answer"),
        "elicitation_invalid_choice",
        "pending",
    );
    assert_eq!(option_ids(refused), Vec::<&str>::new());
    assert!(refused.get("answeredChoiceId").is_none());

    let withdrawn = result(reply_at(s, 4, aft, "consent.withdraw"));
    assert_eq!(withdrawn["state"], "refused:access_withdrawn");
    assert_eq!(withdrawn["outcome"], "access_withdrawn");

    let after = result(reply_at(s, 5, "phone", "consent.get"));
    assert_eq!(after["elicitationId"], id);
    assert_eq!(after["state"], "withdrawn");
    assert_eq!(after["outcome"], "access_withdrawn");
    assert_eq!(after["code"], "access_withdrawn");
    assert!(after.get("answeredChoiceId").is_none());
    assert_eq!(option_ids(after), Vec::<&str>::new());
    let empty = result(reply_at(s, 6, "phone", "consent.list_pending"));
    assert_eq!(empty["records"].as_array().unwrap().len(), 0);
}

fn assert_sandbox_escape(groups: &[(String, Vec<&Value>)]) {
    assert_story_order(
        groups,
        &[
            "run once",
            "declined",
            "always allow these programs",
            "presence check on approval",
            "without approval feature",
            "expired then answered",
            "the same answer twice",
        ],
    );
    let aft = "requester_aft";

    let s = named(groups, "run once", 4);
    let once_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_eq!(s[0]["request"]["params"]["kind"], "sandbox_escape");
    assert_eq!(result(&s[1]["reply"])["default"], "decline");
    assert_eq!(option_ids(result(&s[1]["reply"])), ["run_once", "decline"]);
    let once = ok_answer(reply_at(s, 2, "phone", "consent.answer"), false, "run_once");
    assert_eq!(once["elicitationId"], once_id);
    assert_eq!(once["answeredDevice"], THIS_DEVICE);
    assert!(once.get("presence").is_none());
    let once_req = result(reply_at(s, 3, aft, "consent.get"));
    assert_eq!(once_req["state"], "answered");
    assert_eq!(once_req["answered_choice_id"], "run_once");

    let s = named(groups, "declined", 3);
    let decline_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    let declined = ok_answer(reply_at(s, 1, "phone", "consent.answer"), false, "decline");
    assert_eq!(declined["elicitationId"], decline_id);
    let decline_req = result(reply_at(s, 2, aft, "consent.get"));
    assert_eq!(decline_req["state"], "answered");
    assert_eq!(decline_req["answered_choice_id"], "decline");

    let s = named(groups, "always allow these programs", 5);
    let always_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    let with_always = result(reply_at(s, 1, "phone", "consent.get"));
    assert_eq!(
        option_ids(with_always),
        ["run_once", "decline", "always_programs"]
    );
    assert_eq!(with_always["default"], "decline");
    assert!(with_always["sandboxEscape"]["always_programs"]["programs"].is_array());
    let without_always = result(reply_at(s, 2, "phone", "consent.get"));
    assert_eq!(option_ids(without_always), ["run_once", "decline"]);
    assert!(without_always["sandboxEscape"]
        .get("always_programs")
        .is_none());
    let always_ok = ok_answer(
        reply_at(s, 3, "phone", "consent.answer"),
        false,
        "always_programs",
    );
    assert_eq!(always_ok["elicitationId"], always_id);
    assert_eq!(always_ok["answeredDevice"], THIS_DEVICE);
    assert_eq!(
        result(reply_at(s, 4, aft, "consent.get"))["answered_choice_id"],
        "always_programs"
    );

    let s = named(groups, "presence check on approval", 4);
    let pres_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_eq!(
        result(reply_at(s, 1, "phone", "consent.get"))["requirePresence"],
        true
    );
    result_refusal(
        reply_at(s, 2, "phone", "consent.answer"),
        "elicitation_presence_required",
        "pending",
    );
    let pres_ok = ok_answer(reply_at(s, 3, "phone", "consent.answer"), false, "run_once");
    assert_eq!(pres_ok["elicitationId"], pres_id);
    assert_eq!(pres_ok["presence"], "verified");

    let s = named(groups, "without approval feature", 7);
    let hidden_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    let list = result(reply_at(s, 1, "phone", "consent.list_pending"));
    assert!(list["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|card| card["elicitationId"] != hidden_id));
    transport_refusal(
        reply_at(s, 2, "phone", "consent.get"),
        "elicitation_not_found",
    );
    transport_refusal(
        reply_at(s, 3, "phone", "consent.answer"),
        "elicitation_sandbox_escape_approval_required",
    );
    transport_refusal(
        reply_at(s, 4, "phone", "consent.answer"),
        "elicitation_sandbox_escape_approval_required",
    );
    assert_eq!(
        result(reply_at(s, 5, "phone", "consent.get"))["state"],
        "pending"
    );
    let recovered = ok_answer(reply_at(s, 6, "phone", "consent.answer"), false, "decline");
    assert_eq!(recovered["elicitationId"], hidden_id);

    let s = named(groups, "expired then answered", 4);
    let expiring_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    assert_eq!(s[1]["clockMs"], 1_800_000_060_000_i64);
    transport_refusal(
        reply_at(s, 1, "phone", "consent.answer"),
        "elicitation_expired",
    );
    transport_refusal(
        reply_at(s, 2, "phone", "consent.answer"),
        "elicitation_expired",
    );
    let expired = result(reply_at(s, 3, "phone", "consent.get"));
    assert_eq!(expired["elicitationId"], expiring_id);
    assert_eq!(expired["state"], "expired");
    assert_eq!(expired["answeredAtMs"], expired["expiresAtMs"]);
    assert!(expired.get("answeredChoiceId").is_none());

    let s = named(groups, "the same answer twice", 3);
    let twice_id = filed_id(reply_at(s, 0, aft, "consent.request"));
    let first_try = ok_answer(reply_at(s, 1, "phone", "consent.answer"), false, "run_once");
    assert_eq!(first_try["elicitationId"], twice_id);
    let again = ok_answer(reply_at(s, 2, "phone", "consent.answer"), true, "run_once");
    assert_eq!(again, first_try);
}

fn assert_refusals(groups: &[(String, Vec<&Value>)]) {
    assert_story_order(groups, &["no operator rights", "malformed client features"]);

    let s = named(groups, "no operator rights", 9);
    let consent_id = filed_id(reply_at(s, 0, "requester_cerebellum", "consent.request"));
    let tool_id = filed_id(reply_at(s, 1, "requester_aft", "consent.request"));
    assert!(consent_id.starts_with("el_"));
    assert!(tool_id.starts_with("acc_"));
    let non_op = "non_operator_phone";
    transport_refusal(
        reply_at(s, 2, non_op, "consent.list_pending"),
        "elicitation_operator_required",
    );
    transport_refusal(
        reply_at(s, 3, non_op, "consent.get"),
        "elicitation_requester_refused",
    );
    transport_refusal(
        reply_at(s, 4, non_op, "consent.answer"),
        "elicitation_operator_required",
    );
    transport_refusal(
        reply_at(s, 5, non_op, "consent.get"),
        "elicitation_not_owner",
    );
    transport_refusal(
        reply_at(s, 6, non_op, "consent.answer"),
        "elicitation_operator_required",
    );
    for (index, id) in [(7, consent_id), (8, tool_id)] {
        let got = result(reply_at(s, index, "phone", "consent.get"));
        assert_eq!(got["elicitationId"], id);
        assert_eq!(got["state"], "pending");
        assert!(got.get("answeredChoiceId").is_none());
    }

    let s = named(groups, "malformed client features", 10);
    let target_id = filed_id(reply_at(s, 0, "requester_cerebellum", "consent.request"));
    for (offset, step) in s[1..=7].iter().enumerate() {
        let index = offset + 1;
        let method = step["request"]["method"].as_str().unwrap();
        assert!(step["request"]["params"].get("clientFeatures").is_some());
        transport_refusal(
            reply_at(s, index, "phone", method),
            "elicitation_invalid_request",
        );
        assert_eq!(
            step["reply"]["message"], "clientFeatures must be an array of strings",
            "malformed clientFeatures message at story step {index}"
        );
    }
    let got = result(reply_at(s, 8, "phone", "consent.get"));
    assert_eq!(got["elicitationId"], target_id);
    assert_eq!(got["state"], "pending");
    assert!(got.get("answeredChoiceId").is_none());
    assert_eq!(
        record_with_id(reply_at(s, 9, "phone", "consent.list_pending"), target_id)["state"],
        "pending"
    );
}

fn assert_target_id(groups: &[(String, Vec<&Value>)]) {
    let names = ["a target with a catalog name", "a malformed catalog name"];
    assert_story_order(groups, &names);
    let story = named(groups, names[0], 6);
    let result = |step: usize| &story[step]["reply"]["result"];
    let plain = serde_json::json!({"kind":"app","label":"Mail"});
    let mut with_id = plain.clone();
    with_id["id"] = "@example/plugin-mail".into();
    assert_eq!(result(1)["target"], plain);
    assert_eq!(result(2)["elicitation_id"], result(0)["elicitation_id"]);
    assert_eq!(result(3)["records"].as_array().unwrap().len(), 1);
    assert_eq!(result(3)["records"][0]["target"], with_id);
    assert_eq!(result(4)["target"], with_id);
    assert_eq!(result(5)["target"], with_id);
    let refused = &named(groups, names[1], 1)[0]["reply"];
    assert_eq!(refused["code"], "elicitation_invalid_request");
}

#[tokio::test(flavor = "current_thread")]
async fn phone_ordinary_cards_pin_the_facts_of_each_story() {
    // Assert facts on freshly generated replies, not just the files on disk, so
    // a handler regression fails these named story checks in words.
    let generated = phone_ordinary_cards::generate().await;
    let load = |name: &str| -> Value { serde_json::from_slice(&generated[name]).unwrap() };

    let consent = load("consent.json");
    assert_eq!(consent["case"], "consent");
    let consent_groups = story_groups(consent["steps"].as_array().unwrap());
    assert_consent(&consent_groups);

    let tool = load("tool-permission.json");
    assert_eq!(tool["case"], "tool_permission");
    let tool_groups = story_groups(tool["steps"].as_array().unwrap());
    assert_tool_permission(&tool_groups);

    let macos = load("macos-permission.json");
    assert_eq!(macos["case"], "macos_permission");
    let macos_groups = story_groups(macos["steps"].as_array().unwrap());
    assert_macos_permission(&macos_groups);

    let sandbox = load("sandbox-escape.json");
    assert_eq!(sandbox["case"], "sandbox_escape");
    let sandbox_groups = story_groups(sandbox["steps"].as_array().unwrap());
    assert_sandbox_escape(&sandbox_groups);

    let refusals = load("refusals.json");
    assert_eq!(refusals["case"], "refusals");
    let refusals_groups = story_groups(refusals["steps"].as_array().unwrap());
    assert_refusals(&refusals_groups);

    let target = load("target-id.json");
    assert_eq!(target["case"], "target_id");
    let target_groups = story_groups(target["steps"].as_array().unwrap());
    assert_target_id(&target_groups);

    // The README table lists each story name once, with its file and a summary.
    let readme = std::str::from_utf8(&generated["README.md"]).unwrap();
    let rows: Vec<&str> = readme
        .lines()
        .filter(|line| {
            line.starts_with("| `")
                && line
                    .split('|')
                    .nth(2)
                    .is_some_and(|cell| cell.trim().ends_with(".json`"))
        })
        .collect();
    let expected_files = [
        ("consent.json", &consent_groups),
        ("tool-permission.json", &tool_groups),
        ("macos-permission.json", &macos_groups),
        ("sandbox-escape.json", &sandbox_groups),
        ("refusals.json", &refusals_groups),
        ("target-id.json", &target_groups),
    ];
    let expected_rows: usize = expected_files.iter().map(|(_, g)| g.len()).sum();
    assert_eq!(rows.len(), expected_rows, "one README table row per story");
    for (file, groups) in expected_files {
        for (name, _) in groups {
            let prefix = format!("| `{name}` | `{file}` | ");
            let matching: Vec<_> = rows.iter().filter(|row| row.starts_with(&prefix)).collect();
            assert_eq!(matching.len(), 1, "README row for {file} story {name}");
            let summary = matching[0]
                .trim_start_matches(&prefix)
                .trim_end_matches('|')
                .trim();
            assert!(!summary.is_empty(), "README summary for {name}");
        }
    }
}
