use crate::sandbox_escape;
use crate::support;
use crate::watch_pending;
use crate::whole_corpus;

use std::{sync::Arc, time::Duration};

use ck_cingulate::ScopeLife;
use sandbox_escape::*;
use serde_json::{json, Value};
use support::worker;

#[test]
fn applies_to_survives_closed_sandbox_escape_normalization() {
    let mut body = filing("applies-to-example");
    body["applies_to"] = json!("every_computer");
    let decoded = cingulate_decode::ConsentRequest::decode(body).unwrap();
    assert_eq!(decoded.applies_to.as_deref(), Some("every_computer"));
    assert_eq!(decoded.default, "decline");
    assert_eq!(decoded.on_expiry, "deny");
}

#[test]
fn no_answer_survives_closed_sandbox_escape_normalization() {
    let mut body = filing("no-answer-example");
    let text = "The command will not run.";
    body["no_answer"] = json!(text);
    let decoded = cingulate_decode::ConsentRequest::decode(body).unwrap();
    assert_eq!(decoded.no_answer.as_deref(), Some(text));
    assert_eq!(decoded.default, "decline");
    assert_eq!(decoded.on_expiry, "deny");
}

macro_rules! refused_field {
    ($name:ident, $field:literal, $value:expr, $message:literal) => {
        #[tokio::test]
        async fn $name() {
            let f = fixture().await;
            let error = f.call(&filer("aft"), "consent.request", invalid_filing($field, $value)).await
                .expect_err(concat!("filing must refuse ", stringify!($name)));
            assert_eq!(error, json!({"code":"elicitation_invalid_request","message":$message}));
            assert!(f.rows()[0].is_empty());
        }
    };
}

refused_field!(
    refuses_unknown_key,
    "agent_id",
    json!("substitute-agent"),
    "invalid sandbox_escape fields"
);
refused_field!(
    refuses_long_command,
    "command",
    json!("é".repeat(2001)),
    "invalid sandbox_escape command length"
);
refused_field!(
    refuses_command_control,
    "command",
    json!("printf example\u{0085}"),
    "invalid sandbox_escape command control character"
);
refused_field!(
    refuses_command_bidi,
    "command",
    json!("printf example\u{202e}"),
    "invalid sandbox_escape command text direction"
);
refused_field!(
    refuses_relative_cwd,
    "cwd",
    json!("example/orchard"),
    "invalid sandbox_escape cwd"
);
refused_field!(
    refuses_relative_shell,
    "shell",
    json!("sh"),
    "invalid sandbox_escape shell"
);
refused_field!(
    refuses_long_expiry,
    "expires_in_ms",
    json!(600_001),
    "invalid sandbox_escape expires_in_ms"
);
refused_field!(
    refuses_no_expiry,
    "expires_in_ms",
    json!(0),
    "invalid sandbox_escape expires_in_ms"
);
refused_field!(
    refuses_blank_call_key,
    "call_key",
    json!(" \t"),
    "invalid sandbox_escape call_key"
);
refused_field!(
    refuses_blank_command,
    "command",
    json!(" \n\t"),
    "invalid sandbox_escape command length"
);
refused_field!(
    refuses_long_reason,
    "reason",
    json!("é".repeat(161)),
    "invalid sandbox_escape reason"
);
refused_field!(
    refuses_multiline_reason,
    "reason",
    json!("first\u{2028}second"),
    "invalid sandbox_escape reason"
);
refused_field!(
    refuses_unknown_level,
    "escapes_level",
    json!("off"),
    "invalid sandbox_escape fields"
);
refused_field!(
    refuses_nonboolean_background,
    "background",
    json!("true"),
    "invalid sandbox_escape fields"
);

#[tokio::test]
async fn refuses_extra_filing_chrome_and_missing_fields() {
    let f = fixture().await;
    let aft = filer("aft");
    let mut extra = filing("extra");
    extra["title"] = json!("Replace the warning");
    let mut missing = filing("missing");
    missing["sandbox_escape"]
        .as_object_mut()
        .unwrap()
        .remove("expires_in_ms");
    for bad in [extra, missing] {
        assert_eq!(
            f.call(&aft, "consent.request", bad)
                .await
                .expect_err("filing must be the closed, complete object")["code"],
            "elicitation_invalid_request"
        );
    }
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn refuses_filer_other_than_aft() {
    let f = fixture().await;
    assert_eq!(
        f.call(&filer("broca"), "consent.request", filing("wrong-filer"))
            .await
            .expect_err("a stamped agent is not enough without AFT requester authority")["code"],
        "elicitation_requester_refused"
    );
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn refuses_aft_without_scope_or_with_agentless_ephemeral_scope() {
    let f = fixture().await;
    let mut aft = filer("aft");
    let scope = aft.scope.as_mut().unwrap();
    scope.kind = subc_protocol::scope::ScopeKind::Ephemeral;
    scope.attributes.agent_id = None;
    for stamp in [
        &aft,
        &ck_cingulate::Stamp {
            scope: None,
            ..aft.clone()
        },
    ] {
        assert_eq!(
            f.call(stamp, "consent.request", filing("no-agent"))
                .await
                .expect_err("a carried agent ID cannot substitute for a daemon agent scope")
                ["code"],
            "elicitation_requester_refused"
        );
    }
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn preserves_full_command_and_fixed_text_on_every_served_surface() {
    let f = fixture().await;
    let mut aft = filer("aft");
    aft.carried_agent_id = "untrusted-agent".into();
    let command = format!(" \n\t{} ", "é".repeat(1996));
    let mut request = filing("preserve");
    request["sandbox_escape"]["command"] = json!(command);
    let id = f.request(&aft, request.clone()).await;
    for surface in [phone(), desktop()] {
        let card = f.ok(&surface, "consent.get", get(&id)).await;
        assert_eq!(card["sandboxEscape"], request["sandbox_escape"]);
        assert_eq!(
            card["subject"],
            json!({"agentId":AGENT,"headAgentId":AGENT,"label":"Lark"})
        );
        assert_eq!(card["title"], "Run one command outside the sandbox?");
        assert_eq!(
            card["prompt"],
            "Runs outside the “Standard” sandbox, with full access to your logins and files."
        );
        assert_eq!(card["expiresAtMs"], EXPIRY);
        assert_eq!(card["default"], "decline");
        assert_eq!(card["onExpiry"], "deny");
        assert_eq!(
            card["options"],
            json!([
                {"id":"run_once","label":"Run once","effect":"grant"},
                {"id":"decline","label":"Don't run","effect":"decline"}
            ])
        );
    }
    let record = f
        .ok(&aft, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(record["sandbox_escape"], request["sandbox_escape"]);
    assert_eq!(record["expires_at_ms"], EXPIRY);
}

#[tokio::test]
async fn an_app_shows_that_a_command_was_not_fully_read_and_the_filer_reads_its_own_word() {
    const NOTE: &str = "AFT couldn't read every part of this command, so it may use files that \
                        aren't shown here.";
    let f = fixture().await;
    let aft = filer("aft");
    for (key, partly_read) in [("all", None), ("no", Some(false)), ("yes", Some(true))] {
        let mut request = filing(key);
        if let Some(value) = partly_read {
            request["sandbox_escape"]["partly_read"] = json!(value);
        }
        let id = f.request(&aft, request.clone()).await;
        for surface in [production_phone(), desktop()] {
            let list = json!({"clientFeatures":[FEATURE]});
            let list = f.ok(&surface, "consent.list_pending", list).await;
            let listed = list["records"].as_array().unwrap().iter();
            let listed = listed
                .filter(|card| card["elicitationId"] == *id)
                .collect::<Vec<_>>();
            assert_eq!(listed.len(), 1);
            let card = f.ok(&surface, "consent.get", get(&id)).await;
            for card in [listed[0], &card] {
                let note = (partly_read == Some(true)).then(|| json!(NOTE));
                assert_eq!(card.get("commandNote"), note.as_ref(), "{key}");
                assert!(card["sandboxEscape"].get("partly_read").is_none());
            }
        }
        let own = json!({"elicitation_id":id});
        let record = f.ok(&aft, "consent.get", own).await;
        assert_eq!(record["sandbox_escape"], request["sandbox_escape"]);
        assert!(record.get("commandNote").is_none() && record.get("command_note").is_none());
    }
    for value in [json!(null), json!("yes"), json!(1)] {
        let error = f
            .call(
                &aft,
                "consent.request",
                invalid_filing("partly_read", value),
            )
            .await
            .unwrap_err();
        assert_eq!(error["code"], "elicitation_invalid_request");
        assert_eq!(error["message"], "invalid sandbox_escape partly_read");
    }

    let mut always = always_filing("always", false);
    always["sandbox_escape"]["partly_read"] = json!(true);
    let error = (f.call(&aft, "consent.request", always.clone()).await).unwrap_err();
    assert_eq!(error["code"], "elicitation_invalid_request");
    let both = "sandbox_escape always_programs cannot be combined with partly_read";
    assert_eq!(error["message"], both);
    always["sandbox_escape"]["partly_read"] = json!(false);
    f.request(&aft, always).await;
}

/// The apps show `reason` as the agent's words, so the filer's own sentence has a place
/// of its own. An app that shows cards in another language needs the facts of every
/// text; a note without them keeps the whole card in English.
#[tokio::test]
async fn the_filers_note_stands_under_the_command_and_not_in_the_agents_words() {
    let f = fixture().await;
    let aft = filer("aft");
    let text = "Only this program runs outside the sandbox.";
    let words = json!({"code":"only_this_program_runs_outside"});
    for (key, words) in [("with", Some(words)), ("without", None)] {
        let mut request = filing(key);
        request["sandbox_escape"]["command_note"] = json!({"text":text});
        if let Some(words) = &words {
            request["sandbox_escape"]["command_note"]["words"] = words.clone();
        }
        let id = f.request(&aft, request.clone()).await;
        for surface in [production_phone(), desktop()] {
            let card = f.ok(&surface, "consent.get", get(&id)).await;
            assert_eq!(card["commandNote"], text);
            assert_eq!(
                card["sandboxEscape"]["reason"],
                request["sandbox_escape"]["reason"]
            );
            assert!(card["sandboxEscape"].get("command_note").is_none());
            assert_eq!(card.pointer("/words/command_note"), words.as_ref(), "{key}");
            assert_eq!(card.get("words").is_some(), words.is_some(), "{key}");
        }
        let record = (f.ok(&aft, "consent.get", json!({"elicitation_id":id}))).await;
        assert_eq!(record["sandbox_escape"], request["sandbox_escape"]);
        assert!(record.get("commandNote").is_none() && record.get("command_note").is_none());
    }
}

#[tokio::test]
async fn a_note_that_does_not_fit_one_line_is_refused() {
    let f = fixture().await;
    let aft = filer("aft");
    let text = |text: String| json!({"text":text});
    let long = "é".repeat(500);
    let mut fits = filing("longest");
    fits["sandbox_escape"]["command_note"] = text(long.clone());
    f.request(&aft, fits).await;
    let note = "invalid sandbox_escape command_note";
    let bad_text = "invalid sandbox_escape command_note.text";
    let bad_words = "sandbox_escape command_note.words is invalid";
    for (value, message) in [
        (json!(null), note),
        (json!("Only this program runs outside."), note),
        (
            json!({"words":{"code":"only_this"}}),
            "invalid sandbox_escape fields",
        ),
        (
            json!({"text":"One","label":"Two"}),
            "invalid sandbox_escape fields",
        ),
        (text(String::new()), bad_text),
        (text(" ".into()), bad_text),
        (text(long + "é"), bad_text),
        (text("One\nTwo".into()), bad_text),
        (text("One\tTwo".into()), bad_text),
        (text("One\u{202e}Two".into()), bad_text),
        (text("One\u{200b}Two".into()), bad_text),
        (json!({"text":"One","words":null}), bad_words),
        (
            json!({"text":"One","words":{"code":"one","odd":1}}),
            bad_words,
        ),
    ] {
        let shown = value.to_string();
        let error = (f.call(
            &aft,
            "consent.request",
            invalid_filing("command_note", value),
        ))
        .await
        .unwrap_err();
        assert_eq!(error["code"], "elicitation_invalid_request", "{shown}");
        assert_eq!(error["message"], message, "{shown}");
    }
    let mut both = filing("both");
    both["sandbox_escape"]["command_note"] = text("One".into());
    both["sandbox_escape"]["partly_read"] = json!(true);
    let error = (f.call(&aft, "consent.request", both)).await.unwrap_err();
    assert_eq!(
        error["message"],
        "sandbox_escape command_note cannot be combined with partly_read"
    );
}

#[tokio::test]
async fn worker_uses_daemon_head_attribution_and_head_cannot_answer() {
    let f = fixture().await;
    let worker = from_worker();
    let id = f.request(&worker, filing("worker")).await;
    let card = f.ok(&phone(), "consent.get", get(&id)).await;
    assert_eq!(
        card["subject"],
        json!({"agentId":AGENT,"headAgentId":AGENT,"label":"Lark","viaWorker":true})
    );
    let head = filer("aft");
    assert_eq!(
        f.call(&head, "consent.answer", answer(&id, "run_once"))
            .await
            .expect_err("the worker's head must not answer the approval")["code"],
        "elicitation_operator_required"
    );
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);

    let mut fallback = worker;
    fallback
        .scope
        .as_mut()
        .unwrap()
        .attributes
        .on_behalf_of_agent = None;
    let head_identity = cingulate_store::ScopeIdentity {
        agent_id: Some(AGENT.into()),
        ..worker::head()
    };
    let runtime = worker::Runtime::new(Ok(ScopeLife::Live(head_identity)));
    f.handler.set_access_runtime(runtime.clone());
    let id = f.request(&fallback, filing("parent-lookup")).await;
    assert!(!runtime.described.lock().unwrap().is_empty());
    assert_eq!(
        f.ok(&phone(), "consent.get", get(&id)).await["subject"],
        card["subject"]
    );
}

#[tokio::test]
async fn worker_title_comes_from_agent_coordination_on_both_reads() {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let (worker, describe) = WorkerDescribe::install(&f, &sample, Some(sample["reply"].clone()));
    let request = filing("with-worker-title");
    let id = f.request(&worker, request.clone()).await;
    let card = f.ok(&phone(), "consent.get", get(&id)).await;
    assert_eq!(
        card["subject"],
        json!({
            "agentId": AGENT, "headAgentId": AGENT, "label": "Lark", "viaWorker": true,
            "workerTitle": "Restore the index"
        })
    );
    assert_eq!(card["default"], "decline");
    let requester = f
        .ok(&worker, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(
        requester["subject"],
        json!({
            "agent_id": AGENT, "head_agent_id": AGENT, "label": "Lark", "via_worker": true,
            "worker_title": "Restore the index"
        })
    );
    assert_eq!(
        f.stored_record(&id).subject.worker_title.as_deref(),
        Some("Restore the index")
    );
    assert_eq!(f.request(&worker, request).await, id);
    assert_eq!(describe.calls(), 1);
}

/// The card and the history of answers both say which of its jobs the Fonso's
/// worker asked for.
#[tokio::test]
async fn a_permission_request_of_a_worker_names_its_job() {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let (stamp, describe) = WorkerDescribe::install(&f, &sample, Some(sample["reply"].clone()));
    let head = cingulate_store::ScopeIdentity {
        agent_id: Some(AGENT.into()),
        ..worker::head()
    };
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(head.clone()))));
    let ask = json!({
        "kind":"tool_permission", "call_key":"job", "tool":"bash", "operation":"exec",
        "paths":["/home/alice"], "command":"npm test", "reason":"Runs the tests.",
        "args_hash":"hash", "pattern":"/home/alice/**", "head_policy":"allow"
    });
    let filed = f.ok(&stamp, "consent.request", ask.clone()).await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    assert_eq!(
        f.ok(&stamp, "consent.request", ask).await["elicitation_id"],
        id
    );
    let core = worker::stamp("prefrontal", subc_protocol::scope::ScopeKind::Head);
    let passed_on = json!({
        "elicitation_id":id, "answer":"escalate", "note":"Please decide",
        "answered_by":head
    });
    f.ok(&core, "consent.answer", passed_on).await;
    let card = f.ok(&phone(), "consent.get", get(&id)).await;
    assert_eq!(card["subject"]["viaWorker"], true);
    assert_eq!(card["subject"]["workerTitle"], "Restore the index");

    let allow = json!({"elicitationId":id, "choiceId":"allow_once"});
    f.ok(&phone(), "consent.answer", allow).await;
    let entry = f.history_entry(&id);
    assert_eq!(entry["subject"]["worker_title"], "Restore the index");
    assert!(describe.calls() >= 1);
}

#[tokio::test]
async fn worker_title_lookup_is_only_for_sandbox_escape_on_workers() {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let (worker, describe) = WorkerDescribe::install(&f, &sample, Some(sample["reply"].clone()));
    let head = f.request(&filer("aft"), filing("head-no-title")).await;
    assert!(f.stored_record(&head).subject.worker_title.is_none());

    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(
            cingulate_store::ScopeIdentity {
                agent_id: Some(AGENT.into()),
                ..worker::head()
            },
        ))));
    let consent = f.request(&worker, support::app_body()).await;
    let subject = f.stored_record(&consent).subject;
    assert!(subject.via_worker);
    assert!(subject.worker_title.is_none());

    let mut invalid = filing("invalid-worker-title");
    invalid["sandbox_escape"]["worker_title"] = json!("Spoofed title");
    assert_eq!(
        f.call(&worker, "consent.request", invalid)
            .await
            .unwrap_err()["code"],
        "elicitation_invalid_request"
    );
    assert_eq!(describe.calls(), 0);
}

#[tokio::test]
async fn ended_unknown_expired_and_refused_worker_descriptions_leave_the_card_untitled() {
    let f = fixture().await;
    for (name, sample) in [
        (
            "ended",
            include_str!("../../../ck-cingulate/tests/fixtures/worker-describe-v1/ended.json"),
        ),
        (
            "unknown",
            include_str!("../../../ck-cingulate/tests/fixtures/worker-describe-v1/unknown.json"),
        ),
        (
            "expired",
            include_str!("../../../ck-cingulate/tests/fixtures/worker-describe-v1/expired.json"),
        ),
        (
            "refused",
            include_str!("../../../ck-cingulate/tests/fixtures/worker-describe-v1/refused.json"),
        ),
    ] {
        let sample: Value = serde_json::from_str(sample).unwrap();
        let (worker, describe) =
            WorkerDescribe::install(&f, &sample, Some(sample["reply"].clone()));
        let id = f.request(&worker, filing(name)).await;
        let card = f.ok(&phone(), "consent.get", get(&id)).await;
        assert_eq!(
            card["subject"],
            json!({"agentId":AGENT,"headAgentId":AGENT,"label":"Lark","viaWorker":true}),
            "{name}"
        );
        assert_eq!(card["default"], "decline");
        assert_eq!(describe.calls(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn worker_title_lookup_times_out_after_two_seconds_without_refusing_the_card() {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let (worker, describe) = WorkerDescribe::install(&f, &sample, None);
    let request = serde_json::to_vec(&json!({
        "method": "consent.request", "params": filing("timed-out-title")
    }))
    .unwrap();
    let started = tokio::time::Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        f.handler.handle_stamped(&worker, &request),
    )
    .await
    .expect("the title lookup must not keep the filing waiting");
    assert!((Duration::from_secs(2)..=Duration::from_millis(2001)).contains(&started.elapsed()));
    assert_eq!(describe.calls(), 1);
    let subc_client_rs::HandlerOutcome::Response(bytes) = outcome else {
        panic!("the filing should succeed after timing out: {outcome:?}");
    };
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    let id = reply["result"]["elicitation_id"].as_str().unwrap();
    let subject = f.stored_record(id).subject;
    assert!(subject.via_worker);
    assert!(subject.worker_title.is_none());
}

#[tokio::test]
async fn worker_title_is_sanitized_bounded_and_omitted_if_missing_or_blank() {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let noisy = format!(
        " \nR\u{061c}é\u{200f}s\u{202e}u\u{2067}m\u{2028}é\u{009f} {}\t ",
        "界".repeat(130)
    );
    let exact = "界".repeat(120);
    for (key, title, expected) in [
        (
            "bounded-title",
            Some(noisy),
            Some(format!("Résumé {}…", "界".repeat(112))),
        ),
        ("exact-title", Some(exact.clone()), Some(exact)),
        ("missing-title", None, None),
        ("blank-title", Some(" \u{2066}\n ".into()), None),
    ] {
        let mut reply = sample["reply"].clone();
        let result = reply["result"].as_object_mut().unwrap();
        if let Some(title) = title {
            result.insert("title".into(), json!(title));
        } else {
            result.remove("title");
        }
        let (worker, describe) = WorkerDescribe::install(&f, &sample, Some(reply));
        let id = f.request(&worker, filing(key)).await;
        let card = f.ok(&phone(), "consent.get", get(&id)).await;
        assert_eq!(
            card["subject"].get("workerTitle").and_then(Value::as_str),
            expected.as_deref(),
            "{key}"
        );
        assert_eq!(describe.calls(), 1);
    }
}

#[tokio::test]
async fn refuses_worker_with_unconfirmed_head() {
    let f = fixture().await;
    let mut worker = from_worker();
    worker.scope.as_mut().unwrap().attributes.on_behalf_of_agent = None;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Unknown)));
    assert_eq!(
        f.call(&worker, "consent.request", filing("unknown-parent"))
            .await
            .expect_err("a worker with no confirmed head cannot file")["code"],
        "access_unavailable"
    );
    assert!(f.rows()[0].is_empty());
}

#[tokio::test]
async fn unsigned_desktop_reads_pending_but_cannot_answer() {
    let f = fixture().await;
    let id = f.request(&filer("aft"), filing("unsigned")).await;
    assert_eq!(
        f.ok(&desktop(), "consent.get", get(&id)).await["state"],
        "pending"
    );
    for choice in ["run_once", "decline"] {
        assert_eq!(
            f.call(&desktop(), "consent.answer", answer(&id, choice))
                .await
                .expect_err("feature support is not authority to answer")["code"],
            "elicitation_sandbox_escape_approval_required"
        );
    }
    assert_eq!(
        f.ok(&phone(), "consent.get", get(&id)).await["state"],
        "pending"
    );
}

#[tokio::test]
async fn phone_without_renderer_feature_cannot_see_or_answer() {
    let f = fixture().await;
    let id = f.request(&filer("aft"), filing("unsupported")).await;
    assert_eq!(
        f.call(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
            .expect_err("a client without the full-command renderer must not see the card")["code"],
        "elicitation_not_found"
    );
    assert_eq!(f.call(&phone(), "consent.answer", json!({"elicitationId":id,"choiceId":"run_once","clientFeatures":["secret-use-approval"]})).await
        .expect_err("a device without renderer support cannot authorize the command")["code"], "elicitation_sandbox_escape_approval_required");
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
}

#[tokio::test]
async fn plain_desktop_cannot_get_or_answer_sandbox_escape() {
    let f = fixture().await;
    let direct = support::stamp("direct");
    let id = f.request(&filer("aft"), filing("sample-desktop")).await;
    for (method, params) in [
        ("consent.get", get(&id)),
        ("consent.answer", answer(&id, "run_once")),
    ] {
        assert_eq!(
            f.call(&direct, method, params).await.unwrap_err()["code"],
            "elicitation_operator_required",
            "{method}"
        );
    }
}

#[tokio::test]
async fn one_approval_cannot_refresh_or_replace_the_command_even_after_restart() {
    let f = fixture().await;
    let aft = filer("aft");
    let original = filing("replay-once");
    let id = f.request(&aft, original.clone()).await;
    let mut changed = original.clone();
    changed["sandbox_escape"]["command"] = json!("printf changed");
    changed["sandbox_escape"]["cwd"] = json!("/example/greenhouse");
    changed["sandbox_escape"]["shell"] = json!("/example/bin/other-sh");
    f.clock.set(NOW + 1);
    assert_eq!(f.request(&aft, changed.clone()).await, id);
    let approved = f
        .ok(
            &production_phone(),
            "consent.answer",
            answer(&id, "run_once"),
        )
        .await;
    assert_eq!(approved["alreadyAnswered"], false);
    assert_eq!(approved["elicitation"]["answeredDevice"], DEVICE);
    assert_eq!(
        approved["elicitation"]["sandboxEscape"],
        original["sandbox_escape"]
    );
    assert_eq!(
        f.ok(
            &production_phone(),
            "consent.answer",
            answer(&id, "run_once")
        )
        .await["alreadyAnswered"],
        true
    );
    let executed = f
        .ok(
            &aft,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"}),
        )
        .await;
    assert_eq!(executed["execution"], "executed");

    let restarted = support::Fixture::open_seeded(
        None,
        cingulate_store::CHANGE_LOG_ROWS,
        Arc::new(LarkResolver),
        |path| {
            f.sql()
                .execute("VACUUM INTO ?1", [path.to_str().unwrap()])
                .unwrap();
        },
    )
    .await;
    drop(f);
    restarted.clock.set(NOW + 10);
    assert_eq!(restarted.request(&aft, changed.clone()).await, id);
    let record = restarted
        .ok(
            &aft,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
    assert_eq!(record["sandbox_escape"], original["sandbox_escape"]);
    assert_eq!(record["answered_choice_id"], "run_once");
    assert_eq!(record["execution"], "executed");
    assert_eq!(record["expires_at_ms"], EXPIRY);
    assert_eq!(restarted.rows()[0].len(), 1);

    restarted.clock.set(EXPIRY + cingulate_store::RETENTION_MS);
    restarted
        .ok(
            &phone(),
            "consent.list_pending",
            json!({"clientFeatures":[FEATURE]}),
        )
        .await;
    assert_eq!(
        restarted.request(&aft, changed).await,
        id,
        "pruning payload cannot permit the call again"
    );
}

#[tokio::test]
async fn decline_withdrawal_and_expiry_do_not_grant() {
    let f = fixture().await;
    let aft = filer("aft");
    let declined = f.request(&aft, filing("decline")).await;
    let decline = f
        .ok(&phone(), "consent.answer", answer(&declined, "decline"))
        .await;
    assert_eq!(decline["elicitation"]["answeredChoiceId"], "decline");
    assert_eq!(
        f.call(
            &aft,
            "consent.report_execution",
            json!({"elicitation_id":declined,"execution":"executed"})
        )
        .await
        .expect_err("a decline cannot be reported as an approved execution")["code"],
        "elicitation_invalid_execution"
    );

    let withdrawn = f.request(&aft, filing("withdraw")).await;
    let record = f
        .ok(
            &aft,
            "consent.withdraw",
            json!({"elicitation_id":withdrawn}),
        )
        .await;
    assert_eq!(record["state"], "withdrawn");
    assert!(record.get("answered_choice_id").is_none());
    let answer_after_withdrawal = f
        .ok(
            &production_phone(),
            "consent.answer",
            answer(&withdrawn, "run_once"),
        )
        .await;
    assert_eq!(answer_after_withdrawal["ok"], false);
    assert_eq!(answer_after_withdrawal["elicitation"]["state"], "withdrawn");

    let expired = f.request(&aft, filing("expire")).await;
    f.clock.set(EXPIRY - 1);
    let get_pending = f
        .ok(
            &aft,
            "consent.await",
            json!({"elicitation_id":expired,"timeout_ms":0}),
        )
        .await;
    assert_eq!(get_pending["state"], "pending");
    f.clock.set(EXPIRY);
    assert_eq!(
        f.call(
            &production_phone(),
            "consent.answer",
            answer(&expired, "run_once")
        )
        .await
        .expect_err("answers at the deadline must refuse")["code"],
        "elicitation_expired"
    );
    let record = f
        .ok(
            &aft,
            "consent.await",
            json!({"elicitation_id":expired,"timeout_ms":0}),
        )
        .await;
    assert_eq!(record["state"], "expired");
    assert!(record.get("answered_choice_id").is_none());
}

#[tokio::test]
async fn watch_and_list_do_not_expose_card_to_old_renderers() {
    use watch_pending::{Watch, INSTANCE};
    let f = fixture().await;
    f.pin_store_instance(INSTANCE);
    let request = filing("watch");
    let id = f.request(&filer("aft"), request.clone()).await;
    let seen = f
        .ok(
            &desktop(),
            "consent.list_pending",
            json!({"clientFeatures":[FEATURE]}),
        )
        .await;
    assert_eq!(
        seen["records"][0]["sandboxEscape"]["command"],
        request["sandbox_escape"]["command"]
    );
    assert_eq!(
        f.ok(
            &phone(),
            "consent.list_pending",
            json!({"if_revision":seen["revision"]})
        )
        .await["records"],
        json!([])
    );

    let mut visible = Watch::open(
        &f.handler,
        &desktop(),
        json!({"clientFeatures":[FEATURE],"cursor":{"instance":INSTANCE,"version":0}}),
    );
    let mut hidden = Watch::open(
        &f.handler,
        &phone(),
        json!({"cursor":{"instance":INSTANCE,"version":0}}),
    );
    let card = visible.next_value().await["card"].clone();
    assert_eq!(card["sandboxEscape"], request["sandbox_escape"]);
    hidden.quiet().await;
    f.ok(&phone(), "consent.answer", answer(&id, "decline"))
        .await;
    assert_eq!(visible.next_value().await["card"]["state"], "answered");
    f.clock.set(NOW + cingulate_store::RETENTION_MS);
    f.ok(
        &phone(),
        "consent.list_pending",
        json!({"clientFeatures":[FEATURE]}),
    )
    .await;
    assert_eq!(visible.next_value().await["type"], "removed");
    hidden.quiet().await;
    for watch in [visible, hidden] {
        watch.unsubscribe();
        watch.outcome().await;
    }
}

#[tokio::test]
async fn notices_keep_the_approving_device_marker_and_never_include_command_data() {
    let f = fixture().await;
    let id = f.request(&from_worker(), filing("notices")).await;
    let notice = f
        .sql()
        .query_row(
            "SELECT body_json FROM access_notices ORDER BY rowid LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    let notice: Value = serde_json::from_str(&notice).unwrap();
    assert_eq!(notice["elicitation_id"], id);
    assert_eq!(notice["purpose"], "escalated");
    assert_eq!(
        notice["fields"],
        json!({"card_kind":"sandbox_escape","subject":"Lark","expires_at_ms":EXPIRY,"phone_only":true,"via_worker":true})
    );
}

#[tokio::test]
async fn always_programs_validate_the_closed_request_and_preserve_path_bytes() {
    let f = fixture().await;
    let aft = filer("aft");
    for (name, field, params) in invalid_always_filings() {
        let error = f
            .call(&aft, "consent.request", params)
            .await
            .expect_err(name);
        assert_eq!(error["code"], "elicitation_invalid_request", "{name}");
        assert!(
            error["message"].as_str().unwrap().contains(field),
            "{name}: {error}"
        );
    }
    assert!(f.rows()[0].is_empty());

    let mut request = always_filing("limits", true);
    let programs = (0..32).map(|i| format!("/bin/tool-{i:02}{}", "é".repeat(506)));
    let worktrees = (0..32).rev().map(|i| format!("/example/worktree-{i}"));
    request["sandbox_escape"]["always_programs"]["programs"] = json!(programs.collect::<Vec<_>>());
    request["sandbox_escape"]["always_programs"]["worktrees"] =
        json!(worktrees.collect::<Vec<_>>());
    let id = f.request(&aft, request.clone()).await;
    let record = f
        .ok(&aft, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(record["sandbox_escape"], request["sandbox_escape"]);
}

#[tokio::test]
async fn apps_see_hidden_characters_in_paths_and_the_filer_reads_its_own() {
    let f = fixture().await;
    let mut filing = always_filing("odd-names", true);
    let body = &mut filing["sandbox_escape"];
    body["reason"] = json!("Build\tthe \u{202e}app");
    body["cwd"] = json!("/work/a\nb");
    body["shell"] = json!("/bin/s\u{200b}h");
    body["always_programs"] = json!({
        "project_root": "/work/\u{200f}app",
        "programs": ["/bin/ma\u{7f}ke", "/bin/\u{61c}test"],
        "worktrees": [r"C:\work\a".to_owned() + "\u{feff}pp"],
    });
    let id = f.request(&filer("aft"), filing.clone()).await;

    let mut shown = filing["sandbox_escape"].clone();
    shown["reason"] = json!("Build\u{fffd}the \u{fffd}app");
    shown["cwd"] = json!("/work/a\u{fffd}b");
    shown["shell"] = json!("/bin/s\u{fffd}h");
    shown["always_programs"] = json!({
        "project_root": "/work/\u{fffd}app",
        "programs": ["/bin/ma\u{fffd}ke", "/bin/\u{fffd}test"],
        "worktrees": [r"C:\work\a".to_owned() + "\u{fffd}pp"],
    });
    for reader in [production_phone(), desktop()] {
        let card = f.ok(&reader, "consent.get", always_get(&id)).await;
        assert_eq!(card["sandboxEscape"], shown);
        let features = json!({"clientFeatures": always_get(&id)["clientFeatures"]});
        let list = f.ok(&reader, "consent.list_pending", features).await;
        assert_eq!(list["records"][0]["sandboxEscape"], shown);
    }
    let own = f
        .ok(&filer("aft"), "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_eq!(own["sandbox_escape"], filing["sandbox_escape"]);
}

#[tokio::test]
async fn always_programs_are_hidden_from_legacy_operator_get_list_watch_and_answer() {
    use watch_pending::{Watch, INSTANCE};

    let f = fixture().await;
    f.pin_store_instance(INSTANCE);
    let request = always_filing("feature", true);
    let id = f.request(&filer("aft"), request.clone()).await;
    let phone = production_phone();
    let old = f.ok(&phone, "consent.get", get(&id)).await;
    let new = f.ok(&phone, "consent.get", always_get(&id)).await;
    assert!(old["sandboxEscape"].get("always_programs").is_none());
    assert_eq!(new["sandboxEscape"], request["sandbox_escape"]);
    assert_eq!(old["options"].as_array().unwrap().len(), 2);
    assert_eq!(new["options"].as_array().unwrap().len(), 3);
    assert!(new["options"].as_array().unwrap().contains(&json!({
        "id":"always_programs", "label":"Always allow these programs for this project", "effect":"grant"
    })));
    assert_eq!(new["default"], "decline");

    let listed = f
        .ok(
            &phone,
            "consent.list_pending",
            json!({"clientFeatures":[FEATURE]}),
        )
        .await;
    assert_eq!(listed["records"], json!([old]));
    let listed = f
        .ok(
            &phone,
            "consent.list_pending",
            json!({
                "clientFeatures":[FEATURE,ALWAYS_FEATURE], "if_revision":listed["revision"]
            }),
        )
        .await;
    assert_eq!(listed["records"], json!([new]));

    for (features, expected) in [
        (json!([FEATURE]), old),
        (json!([FEATURE, ALWAYS_FEATURE]), new),
    ] {
        let mut watch = Watch::open(
            &f.handler,
            &phone,
            json!({
                "clientFeatures":features,"cursor":{"instance":INSTANCE,"version":0}
            }),
        );
        assert_eq!(watch.next_value().await["card"], expected);
        watch.unsubscribe();
        watch.outcome().await;
    }

    let unknown = f
        .call(&phone, "consent.answer", answer(&id, "not_an_option"))
        .await
        .unwrap_err();
    let mut hidden_choice = answer(&id, "always_programs");
    hidden_choice["includeWorktrees"] = json!(true);
    assert_eq!(
        f.call(&phone, "consent.answer", hidden_choice)
            .await
            .unwrap_err(),
        unknown
    );

    let mut request = always_filing("feature-with-presence", true);
    request["require_presence"] = json!(true);
    let id = f.request(&filer("aft"), request).await;
    let unknown = f
        .ok(&phone, "consent.answer", answer(&id, "not_an_option"))
        .await;
    let hidden_choice = f
        .ok(&phone, "consent.answer", answer(&id, "always_programs"))
        .await;
    assert_eq!(unknown["code"], "elicitation_invalid_choice");
    assert_eq!(hidden_choice, unknown);
}

#[tokio::test]
async fn always_programs_answer_is_explicit_recorded_and_private_to_the_requester() {
    let f = fixture().await;
    let aft = filer("aft");
    let id = f.request(&aft, always_filing("answer", true)).await;
    let production = production_phone();
    let approve = always_answer(&id, Some(json!(false)));
    let mut run_once = answer(&id, "run_once");
    run_once["includeWorktrees"] = json!(false);
    let mut decline = answer(&id, "decline");
    decline["includeWorktrees"] = Value::Null;
    for invalid in [
        always_answer(&id, None),
        always_answer(&id, Some(json!("false"))),
        run_once,
        decline,
    ] {
        let refused = f
            .call(&production, "consent.answer", invalid)
            .await
            .unwrap_err();
        assert_eq!(refused["code"], "elicitation_invalid_choice");
    }
    let refused = f
        .call(&phone(), "consent.answer", approve.clone())
        .await
        .unwrap_err();
    assert_eq!(refused["code"], "peer_build_not_production");
    let get = json!({"elicitation_id":id});
    assert_eq!(
        f.ok(&aft, "consent.get", get.clone()).await["state"],
        "pending"
    );

    let approved = f.ok(&production, "consent.answer", approve.clone()).await;
    assert_eq!(
        approved["elicitation"]["answeredChoiceId"],
        "always_programs"
    );
    assert_eq!(approved["elicitation"]["includeWorktrees"], false);
    let visible = f.ok(&production, "consent.get", always_get(&id)).await;
    assert_eq!(visible["includeWorktrees"], false);
    let hidden = f
        .ok(&production, "consent.get", sandbox_escape::get(&id))
        .await;
    assert!(hidden.get("includeWorktrees").is_none());
    assert!(hidden["sandboxEscape"].get("always_programs").is_none());
    // An app that can't offer the lasting choice still has its label, to say what
    // another device chose.
    assert_eq!(hidden["answeredChoiceId"], "always_programs");
    assert_eq!(hidden["options"], visible["options"]);
    let replay = f.ok(&production, "consent.answer", approve).await;
    assert_eq!(replay["alreadyAnswered"], true);
    let different = f
        .ok(
            &production,
            "consent.answer",
            always_answer(&id, Some(json!(true))),
        )
        .await;
    assert_eq!(different["code"], "conflict");
    assert_eq!(different["elicitation"]["includeWorktrees"], false);

    for record in [
        f.ok(&aft, "consent.get", get).await,
        f.ok(
            &aft,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await,
        f.ok(&aft, "consent.answers", json!({"since":0})).await["records"][0].clone(),
    ] {
        assert_eq!(record["answered_choice_id"], "always_programs");
        assert_eq!(record["include_worktrees"], false);
    }
    let outcomes = f
        .ok(&filer("prefrontal"), "consent.outcomes", json!({"since":0}))
        .await;
    assert_eq!(outcomes["records"], json!([]));
    let execution = f
        .ok(
            &aft,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"}),
        )
        .await;
    assert_eq!(execution["execution"], "executed");

    let id = f.request(&aft, always_filing("no-worktrees", false)).await;
    let refused = f
        .call(
            &production,
            "consent.answer",
            always_answer(&id, Some(json!(false))),
        )
        .await
        .unwrap_err();
    assert_eq!(refused["code"], "elicitation_invalid_choice");
    let approved = f
        .ok(&production, "consent.answer", always_answer(&id, None))
        .await;
    assert_eq!(
        approved["elicitation"]["answeredChoiceId"],
        "always_programs"
    );
    assert!(approved["elicitation"].get("includeWorktrees").is_none());
}

#[tokio::test]
async fn capability_and_served_vector_bytes_are_pinned() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("sandbox-escape-approval/v1")));
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("sandbox-escape-always/v1")));
    whole_corpus::check(&support::corpus(CORPUS), generate().await);
}

#[tokio::test]
async fn worker_title_served_vector_bytes_are_pinned() {
    whole_corpus::check(
        &support::corpus(WORKER_TITLE_CORPUS),
        generate_worker_title().await,
    );
}
