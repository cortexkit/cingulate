use std::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{
    hidden_characters::{is_sentence_hidden, is_strict_name_hidden, replace_sentence_hidden},
    ConsentRequest, TransientPreview,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn consent_body() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap()
}

fn rich_consent_body() -> Value {
    let mut body = consent_body();
    body["facts"] = json!([{"label":"Publisher", "value":"Example Ltd"}]);
    body["preview"] = json!({"label":"Draft", "text":"Hello draft"});
    body["no_answer"] = json!("No answer yet");
    body["requester_ref"] = json!("call-123");
    body["session_ref"] = json!("ses_worker");
    body["parent_session_ref"] = json!("ses_head");
    body["dedup_key"] = json!("dedup-1");
    body["applies_to"] = json!("every_computer");
    body["args_digest"] = json!("ab".repeat(32));
    body["duration"] = json!({"unit":"hour"});
    body["binding"] = json!({"nonce":"opaque"});
    body["options"][0]["detail"] = json!("Once detail");
    body["options"][1]["detail"] = json!("Deny detail");
    body["options"][0]["group"] = json!("danger");
    body["options"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"allow_always", "label":"Allow always", "effect":"grant"}));
    body["inputs"] = json!([{
        "kind": "sealed_text",
        "id": "password",
        "label": "Sudo password",
        "max_bytes": 64,
        "hpke": {
            "suite": "X25519-HKDF-SHA256/HKDF-SHA256/ChaCha20-Poly1305",
            "public_key": URL_SAFE_NO_PAD.encode([7u8; 32]),
        }
    }]);
    body["picks_digest"] = json!("picks-v1");
    body["card_picks"] = json!({"sections":[{
        "key":"calendars", "kind":"calendar", "label":"Calendars",
        "item_noun":"calendars", "provider_module":"calendar_module", "reads":"events.read",
        "min":0, "max":1,
        "options":[
            {"id":"work", "label":"Work", "name":"Work account", "detail":"ada@example.com"},
            {"id":"shifts", "label":"Work shifts", "in":"work"}
        ]
    }]});
    ConsentRequest::decode(body.clone()).expect("rich consent body decodes");
    body
}

fn rich_package_body() -> Value {
    let mut body = consent_body();
    body["kind"] = json!("package");
    body["package"] = json!({
        "package": "meadow-digest",
        "version": 2,
        "code_hash": "a".repeat(64),
        "script": "echo hello",
        "manifest_json": "{\"purpose\":\"summary\"}"
    });
    body["source"] = json!({"language":"Cedar", "text":"permit(principal)"});
    body["dry_run_text"] =
        json!({"summary":"One summary", "would":["Do one thing"], "problems":["One problem"]});
    body["explanation"] = json!({"label":"Why", "text":"Because"});
    body["changes"] = json!({"label":"What changes", "text":"Changes text"});
    body["warnings"] = json!(["Careful"]);
    body["comparison"] = json!({
        "against": "version 1",
        "note": "A note",
        "rows": [{"label":"Field", "change":"changed", "before":"old", "after":"new"}]
    });
    body["capabilities"] = json!({"rows":[{"label":"Capability", "value":"Does things"}]});
    body["preview"] = json!({"label":"Draft", "text":"Preview body"});
    body["options"][0]["detail"] = json!("Grant detail");
    ConsentRequest::decode(body.clone()).expect("rich package body decodes");
    body
}

fn flow_install_body() -> Value {
    let mut body = consent_body();
    body["kind"] = json!("flow_install");
    body["flow_install"] = json!({"flow_id":"daily-fetch", "note":"opaque install body"});
    ConsentRequest::decode(body.clone()).expect("flow_install body decodes");
    body
}

fn flow_decision_body() -> Value {
    let mut body = consent_body();
    body["kind"] = json!("flow_decision");
    body["flow_decision"] = json!({"flow_id":"daily-fetch", "op":"reconcile"});
    body["options"][0]["effect"] = json!("choose");
    body["options"][1]["effect"] = json!("decline");
    ConsentRequest::decode(body.clone()).expect("flow_decision body decodes");
    body
}

fn string_at<'a>(value: &'a Value, pointer: &str) -> &'a str {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("expected a string at {pointer} in {value}"))
}

fn base_for_covered_path(path: &str) -> Value {
    match path.split(['.', '[']).next().unwrap() {
        "explanation" | "changes" | "comparison" | "capabilities" | "dry_run_text" => {
            rich_package_body()
        }
        "warnings" => rich_package_body(),
        "changed_by" | "answer_words" => config_plan_with_authors(),
        _ => rich_consent_body(),
    }
}

fn config_plan_with_authors() -> Value {
    json!({"kind":"config_plan","binding":{},"config_plan":{
        "plan_digest":"digest","base_revision":"42","changes":[{"module_id":"example-tools",
            "path":"/wait","project_id":"garden","old":1800,"new":8100,"old_source":"default","new_source":"project","apply":"live"}],
        "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
    },"changed_by":[{"module_id":"example-tools","path":"/wait","project_id":"garden","authors":[
        {"agent_id":"agent_0123456789abcdef","by":"tool","description":"Wait for the build"}
    ]}],"answer_words":{"approve":"Use the new settings","decline":"Keep the approved ones",
        "note":"The file stays as it is if you keep the approved settings."}})
}

/// String paths (arrays written `[]`) whose text a person reads and that
/// ordinary filings rewrite with U+FFFD.
const COVERED: &[&str] = &[
    "title",
    "prompt",
    "target.label",
    "facts[].label",
    "facts[].value",
    "options[].label",
    "options[].detail",
    "no_answer",
    "preview.label",
    "preview.text",
    "card_picks.sections[].label",
    "card_picks.sections[].options[].label",
    "card_picks.sections[].options[].name",
    "card_picks.sections[].options[].detail",
    "inputs[].label",
    "explanation.label",
    "explanation.text",
    "changes.label",
    "changes.text",
    "warnings[]",
    "comparison.against",
    "comparison.note",
    "comparison.rows[].label",
    "comparison.rows[].before",
    "comparison.rows[].after",
    "capabilities.rows[].label",
    "capabilities.rows[].value",
    "dry_run_text.summary",
    "dry_run_text.would[]",
    "dry_run_text.problems[]",
    "changed_by[].authors[].description",
    "answer_words.approve",
    "answer_words.decline",
    "answer_words.note",
];

fn json_pointer(path: &str) -> String {
    format!("/{}", path.replace('.', "/").replace("[]", "/0"))
}

#[test]
fn every_covered_field_replaces_u202e_and_u200b() {
    let mut pointers = BTreeSet::new();
    for &path in COVERED {
        let pointer = json_pointer(path);
        assert!(
            pointers.insert(pointer.clone()),
            "duplicate covered path {path}"
        );
        for hidden in ['\u{202e}', '\u{200b}'] {
            let mut body = base_for_covered_path(path);
            let original = string_at(&body, &pointer).to_owned();
            *body.pointer_mut(&pointer).unwrap() =
                json!(format!("{hidden}{original}middle{hidden}"));
            let decoded = ConsentRequest::decode(body)
                .unwrap_or_else(|error| panic!("{path} with {hidden:?} refused: {error}"));
            let stored = serde_json::to_value(&decoded).unwrap();
            assert_eq!(
                string_at(&stored, &pointer),
                format!("\u{fffd}{original}middle\u{fffd}"),
                "{path} did not replace U+{:04X}",
                u32::from(hidden),
            );
        }
    }
}

#[test]
fn sentence_set_members_are_replaced_and_kept_characters_stay() {
    let mut replaced = Vec::new();
    for scalar in 0..=0x10ffff {
        if let Some(c) = char::from_u32(scalar).filter(|&c| is_sentence_hidden(c)) {
            replaced.push(c);
        }
    }
    // Pin the size of the set so an accidental range edit cannot pass silently.
    assert_eq!(replaced.len(), 82, "unexpected sentence-hidden set size");
    assert_eq!(replace_sentence_hidden("plain\ntext\té"), "plain\ntext\té");

    let mut title = String::from("Start ");
    for &c in &replaced {
        title.push(c);
    }
    title.push_str(" end");
    let mut body = consent_body();
    body["title"] = json!(title);
    let expected_title = format!("Start {} end", "\u{fffd}".repeat(replaced.len()));
    assert_eq!(ConsentRequest::decode(body).unwrap().title, expected_title);

    for &c in &replaced {
        let mut body = consent_body();
        body["target"]["label"] = json!(format!("a{c}b"));
        assert_eq!(
            ConsentRequest::decode(body).unwrap().target.label,
            "a\u{fffd}b",
            "U+{:04X} must be replaced",
            u32::from(c)
        );
    }

    let kept = [
        '\n',
        '\t',
        '\u{200c}',
        '\u{200d}',
        '\u{200e}',
        '\u{200f}',
        '\u{061c}',
        '\u{fe00}',
        '\u{fe0e}',
        '\u{fe0f}',
        '\u{e0000}',
        '\u{e0067}',
        '\u{e007f}',
        '\u{e0100}',
        '\u{e01ef}',
    ];
    let kept_text: String = kept.iter().collect();
    let combined = format!("a{kept_text}b");
    assert_eq!(replace_sentence_hidden(&combined), combined);
    for c in kept {
        assert!(!is_sentence_hidden(c), "U+{:04X} must stay", u32::from(c));
        let mut body = consent_body();
        body["title"] = json!(format!("a{c}b"));
        assert_eq!(
            ConsentRequest::decode(body).unwrap().title,
            format!("a{c}b"),
            "U+{:04X} must stay",
            u32::from(c)
        );
    }

    let hebrew = "שלום\u{200f} עולם\u{200e} (ראה \u{061c}שלט)";
    let persian = "کتاب\u{200c}های من";
    let emoji = "خانواده 👨‍👩‍👧‍👦 و 👩🏽‍💻 و 🏴\u{e0067}\u{e0062}\u{e007f} و ⚙\u{fe0f}";
    let mut body = consent_body();
    body["title"] = json!(hebrew);
    body["facts"] = json!([{"label":"نام", "value":persian}]);
    body["preview"] = json!({"label":"پیش‌نمایش", "text":emoji});
    let decoded = ConsentRequest::decode(body).unwrap();
    assert_eq!(decoded.title, hebrew);
    assert_eq!(decoded.facts[0].value, persian);
    assert_eq!(decoded.preview.as_ref().unwrap().label, "پیش‌نمایش");
    assert_eq!(decoded.preview.as_ref().unwrap().text, emoji);
}

#[test]
fn members_refused_for_controls_today_stay_refused() {
    for control in [
        '\n', '\t', '\r', '\0', '\u{001b}', '\u{7f}', '\u{85}', '\u{9f}',
    ] {
        for text in [format!("Allow{control}now"), format!("{control}Allow")] {
            let mut body = consent_body();
            body["options"][0]["label"] = json!(text);
            assert!(
                ConsentRequest::decode(body).is_err(),
                "option label {control:?}"
            );
        }
        let mut body = consent_body();
        body["no_answer"] = json!(format!("Wait{control}please"));
        assert!(
            ConsentRequest::decode(body).is_err(),
            "no_answer {control:?}"
        );

        for bad in [control.to_string(), "\u{2028}".into(), "\u{2029}".into()] {
            let mut body = rich_consent_body();
            body["card_picks"]["sections"][0]["label"] = json!(format!("Cal{bad}endars"));
            assert!(
                ConsentRequest::decode(body).is_err(),
                "section label {bad:?}"
            );
            let mut body = rich_consent_body();
            body["card_picks"]["sections"][0]["options"][0]["label"] =
                json!(format!("Work{bad}label"));
            assert!(ConsentRequest::decode(body).is_err(), "option pick {bad:?}");
        }
    }

    for bad in ["\u{2028}", "\u{2029}", " leading", "trailing "] {
        let mut body = consent_body();
        body["no_answer"] = json!(bad);
        assert!(ConsentRequest::decode(body).is_err(), "no_answer {bad:?}");
    }

    // Author text allows '\n' today and still does; tabs stay refused, U+202E goes.
    let mut body = rich_package_body();
    body["explanation"]["text"] = json!("line one\nline\u{202e} two");
    body["explanation"]["label"] = json!("label\u{200b}text");
    let decoded = ConsentRequest::decode(body).unwrap();
    let explanation = decoded.explanation.unwrap();
    assert_eq!(explanation.text, "line one\nline\u{fffd} two");
    assert_eq!(explanation.label, "label\u{fffd}text");

    for pointer in [
        "/explanation/label",
        "/explanation/text",
        "/changes/label",
        "/changes/text",
    ] {
        let mut body = rich_package_body();
        *body.pointer_mut(pointer).unwrap() = json!("bad\ttab");
        assert!(
            ConsentRequest::decode(body).is_err(),
            "{pointer} tab refused"
        );
    }
    for pointer in [
        "/warnings/0",
        "/comparison/against",
        "/comparison/rows/0/label",
        "/capabilities/rows/0/label",
    ] {
        let mut body = rich_package_body();
        *body.pointer_mut(pointer).unwrap() = json!("bad\nline");
        assert!(
            ConsentRequest::decode(body).is_err(),
            "{pointer} newline refused"
        );
    }
    for pointer in [
        "/dry_run_text/summary",
        "/dry_run_text/would/0",
        "/dry_run_text/problems/0",
    ] {
        let mut body = rich_package_body();
        *body.pointer_mut(pointer).unwrap() = json!("bad\u{7f}ascii");
        assert!(
            ConsentRequest::decode(body).is_err(),
            "{pointer} ASCII control refused"
        );
    }
    // The U+0085 control is not an ASCII control, so dry_run_text accepts and replaces it.
    let mut body = rich_package_body();
    body["dry_run_text"]["summary"] = json!("next\u{85}line\u{2028}break");
    assert_eq!(
        ConsentRequest::decode(body)
            .unwrap()
            .dry_run_text
            .unwrap()
            .summary,
        "next\u{fffd}line\u{fffd}break"
    );
}

#[test]
fn transient_preview_text_and_digest_are_untouched() {
    let label = "Draft \u{202e}preview";
    let text = "Subject: hi\u{200b}\nRun gpj.exe\u{202e} txt\u{2060}\tend";
    let mut body = consent_body();
    body["transient_preview"] = json!({"label": label, "text": text, "complete": true});
    body["options"][0]["once"] = json!(true);
    let (request, preview) = ConsentRequest::decode_filing(body).unwrap();
    let preview = preview.expect("transient preview returned");
    assert_eq!(preview.label, label);
    assert_eq!(preview.text, text);
    assert!(preview.complete);

    let canonical = serde_jcs::to_vec(&json!({"label": label, "text": text})).unwrap();
    let expected_digest = format!("{:x}", Sha256::digest(&canonical));
    assert_eq!(
        request.preview_digest.as_deref(),
        Some(expected_digest.as_str())
    );
    assert_eq!(
        TransientPreview {
            label: label.into(),
            text: text.into(),
            complete: true
        }
        .digest(),
        expected_digest
    );
    assert!(request.preview.is_none());
    let stored = serde_json::to_value(&request).unwrap();
    assert!(stored.get("transient_preview").is_none());
    assert!(!stored.to_string().contains("gpj.exe"));

    // A control character in transient_preview.label stays refused.
    let mut bad = consent_body();
    bad["transient_preview"] = json!({"label": "Draft\nlabel", "text": text});
    assert!(ConsentRequest::decode(bad).is_err());
}

#[test]
fn ids_digests_and_data_bodies_are_untouched() {
    let mut body = rich_consent_body();
    body["target"]["kind"] = json!("app\u{202e}kind");
    body["options"][2]["id"] = json!("allow\u{202e}always");
    body["dedup_key"] = json!("dedup\u{202e}key");
    body["args_digest"] = json!("digest\u{202e}value");
    body["scope"] = json!({"label": "scope\u{202e}"});
    body["duration"] = json!({"label": "dur\u{202e}"});
    body["binding"] = json!({"label": "bind\u{202e}"});
    body["session_ref"] = json!("ses\u{202e}");
    body["parent_session_ref"] = json!("pses\u{202e}");
    body["picks_digest"] = json!("picks-v1");
    let decoded = ConsentRequest::decode(body).unwrap();
    assert_eq!(decoded.target.kind, "app\u{202e}kind");
    assert_eq!(decoded.options[2].id, "allow\u{202e}always");
    assert_eq!(decoded.dedup_key.as_deref(), Some("dedup\u{202e}key"));
    assert_eq!(decoded.args_digest.as_deref(), Some("digest\u{202e}value"));
    assert_eq!(
        decoded.scope.as_ref().unwrap(),
        &json!({"label": "scope\u{202e}"})
    );
    assert_eq!(
        decoded.duration.as_ref().unwrap(),
        &json!({"label": "dur\u{202e}"})
    );
    assert_eq!(
        decoded.binding.as_ref().unwrap(),
        &json!({"label": "bind\u{202e}"})
    );
    assert_eq!(decoded.session_ref.as_deref(), Some("ses\u{202e}"));
    assert_eq!(decoded.parent_session_ref.as_deref(), Some("pses\u{202e}"));
    assert_eq!(decoded.picks_digest.as_deref(), Some("picks-v1"));

    let mut package = rich_package_body();
    package["package"]["package"] = json!("pkg\u{202e}name");
    package["package"]["script"] = json!("echo \u{202e}gpj");
    package["package"]["manifest_json"] = json!("{\"label\":\"man\u{202e}ifest\"}");
    package["source"]["text"] = json!("permit \u{202e} resource");
    package["source"]["language"] = json!("Ced\u{200b}ar");
    let decoded = ConsentRequest::decode(package).unwrap();
    let pkg = decoded.package.unwrap();
    assert_eq!(pkg.package, "pkg\u{202e}name");
    assert_eq!(pkg.script, "echo \u{202e}gpj");
    assert_eq!(pkg.manifest_json, "{\"label\":\"man\u{202e}ifest\"}");
    let source = decoded.source.unwrap();
    assert_eq!(source.text, "permit \u{202e} resource");
    assert_eq!(source.language, "Ced\u{200b}ar");

    let mut flow = flow_install_body();
    flow["flow_install"] = json!({"note": "install\u{202e}body"});
    let decoded = ConsentRequest::decode(flow).unwrap();
    assert_eq!(
        decoded.flow_install.as_ref().unwrap()["note"],
        json!("install\u{202e}body")
    );
    let mut decision = flow_decision_body();
    decision["flow_decision"] = json!({"note": "decision\u{202e}body"});
    let decoded = ConsentRequest::decode(decision).unwrap();
    assert_eq!(
        decoded.flow_decision.as_ref().unwrap()["note"],
        json!("decision\u{202e}body")
    );

    // Dedicated non-ordinary kinds keep their own rules and bodies.
    let mut sandbox = json!({
        "kind": "sandbox_escape",
        "sandbox_escape": {
            "call_key": "call-1",
            "command": "printf \u{200b}ok",
            "cwd": "/tmp/work\u{200b}",
            "shell": "/bin/sh",
            "escapes_level": "standard",
            "background": false,
            "reason": "Run \u{202e}thing",
            "expires_in_ms": 60000
        }
    });
    let decoded = ConsentRequest::decode(sandbox.clone()).unwrap();
    let body = decoded.sandbox_escape.unwrap();
    assert_eq!(body.command, "printf \u{200b}ok");
    assert_eq!(body.cwd, "/tmp/work\u{200b}");
    assert_eq!(body.reason, "Run \u{202e}thing");
    assert_eq!(decoded.title, "Run one command outside the sandbox?");
    sandbox["no_answer"] = json!("no\u{202e}answer");
    let decoded = ConsentRequest::decode(sandbox).unwrap();
    // Non-ordinary kinds keep their text as filed.
    assert_eq!(decoded.no_answer.as_deref(), Some("no\u{202e}answer"));
}

#[test]
fn a_text_at_its_length_limit_with_a_replaced_character_is_accepted() {
    // char-counted label: 200 scalars before, still 200 after, more bytes.
    let mut body = consent_body();
    body["options"][0]["label"] = json!(format!("\u{00ad}{}", "a".repeat(199)));
    let decoded = ConsentRequest::decode(body).unwrap();
    assert_eq!(
        decoded.options[0].label,
        format!("\u{fffd}{}", "a".repeat(199))
    );

    let mut over = consent_body();
    over["options"][0]["label"] = json!(format!("\u{00ad}{}", "a".repeat(200)));
    assert!(ConsentRequest::decode(over).is_err());

    // Byte-counted fields: each grows from 2-byte U+00AD to 3-byte U+FFFD.
    for (pointer, rest, limit) in [
        ("/warnings/0", 298usize, 300usize),
        ("/dry_run_text/summary", 298, 300),
        ("/explanation/text", 8190, 8192),
        ("/card_picks/sections/0/label", 198, 200),
        ("/card_picks/sections/0/options/0/label", 198, 200),
    ] {
        let mut body = if pointer.starts_with("/card_picks") {
            rich_consent_body()
        } else {
            rich_package_body()
        };
        let at_limit = format!("\u{00ad}{}", "a".repeat(rest));
        assert_eq!(at_limit.len(), limit);
        *body.pointer_mut(pointer).unwrap() = json!(at_limit);
        let decoded = ConsentRequest::decode(body)
            .unwrap_or_else(|error| panic!("{pointer} at byte limit refused: {error}"));
        let stored = serde_json::to_value(&decoded).unwrap();
        let expected = format!("\u{fffd}{}", "a".repeat(rest));
        assert_eq!(string_at(&stored, pointer), expected, "{pointer}");
        assert_eq!(expected.len(), limit + 1);
    }

    let mut over = rich_package_body();
    over["warnings"][0] = json!(format!("\u{00ad}{}", "a".repeat(299)));
    assert!(ConsentRequest::decode(over).is_err());

    // no_answer counts scalars and refuses U+2028/U+2029, but keeps U+202E today.
    let mut body = consent_body();
    body["no_answer"] = json!(format!("\u{202e}{}", "a".repeat(199)));
    assert_eq!(
        ConsentRequest::decode(body).unwrap().no_answer.unwrap(),
        format!("\u{fffd}{}", "a".repeat(199))
    );
}

fn consent_with_words() -> Value {
    let mut body = rich_consent_body();
    body["words"] = json!({
        "title": {"code":"read_page", "module":"sample-module", "values":{
            "sender":{"id":"example-id", "name":"a\u{202e}b"},
            "name":"a\u{202e}b", "people":{"names":["a\u{202e}b"], "total":2},
            "reason":{"text":"a\u{202e}b", "from":"a\u{202e}b"},
            "price":{"nanos":5500000000u64,"currency":"USD"},
            "where":{"choices":["local"],"total":1}, "count":2
        }},
        "prompt":{"join":"sentences", "of":[{"written":"a\u{202e}b"}]},
        "target":{"label":"as_written"}, "no_answer":"as_written",
        "options":{"allow_once":{"label":"as_written","detail":"as_written"},
            "deny":{"label":"as_written","detail":"as_written"}, "allow_always":{"label":"as_written"}},
        "facts":[{"label":"as_written","value":"as_written"}],
        "preview":{"label":"as_written"}, "preview_notes":[{"code":"preview_was_cut"}],
        "inputs":{"password":{"label":"as_written"}},
        "picks":{"calendars":{"label":"as_written","item_noun":"as_written","rows":{
            "work":{"label":"as_written","name":"as_written","detail":"as_written"}, "shifts":{"label":"as_written"}
        }}}
    });
    body
}

#[test]
fn words_clean_every_visible_value_and_written_part() {
    let body = consent_with_words();
    let mut expected = body["words"].clone();
    for path in [
        "/title/values/sender/name",
        "/title/values/name",
        "/title/values/people/names/0",
        "/title/values/reason/text",
        "/title/values/reason/from",
        "/prompt/of/0/written",
    ] {
        *expected.pointer_mut(path).unwrap() = json!("a\u{fffd}b");
    }
    let words = ConsentRequest::decode(body).unwrap().words.unwrap();
    // Codes, modules, join tokens, value names, IDs, choices and currency are
    // data; the strings used to draw a phrase get the display replacement.
    assert_eq!(words, expected);
}

const EXCLUDED_SUBTREES: &[(&str, &str)] = &[
    (
        "words",
        "the phrase strings are checked by words_clean_every_visible_value_and_written_part",
    ),
    (
        "config_plan",
        "dedicated config_plan kind body; not an ordinary filing",
    ),
    (
        "grant",
        "signed grant records and payloads; base64url bytes verified against records",
    ),
    (
        "sandbox_escape",
        "dedicated sandbox kind: command checked for bidi/controls, paths matched later",
    ),
    (
        "secret_use",
        "vault secret_use statement bytes; bound by statement digest",
    ),
    (
        "vault_access",
        "vault vault_access statement bytes; hashed for dedup/digest",
    ),
    (
        "vault_recovery_passkey",
        "vault recovery statement bytes; signed by phone",
    ),
    (
        "flow_install",
        "opaque flow install body shown as data and tied to flow code_hash",
    ),
    ("flow_decision", "opaque flow decision protocol body"),
    (
        "scope",
        "opaque scope value compared by requester; explicitly left untouched",
    ),
    (
        "duration",
        "duration value/token compared by requester; explicitly left untouched",
    ),
    (
        "binding",
        "private requester binding compared byte for byte; explicitly left untouched",
    ),
];

const EXCLUDED_LEAVES: &[(&str, &str)] = &[
    ("inputs[].kind", "fixed discriminator \"sealed_text\""),
    ("inputs[].id", "input id matched against answer input id"),
    ("inputs[].hpke.suite", "fixed HPKE suite constant"),
    (
        "inputs[].hpke.public_key",
        "base64url public key bytes, not display text",
    ),
    (
        "package.package",
        "package identifier inside the install body",
    ),
    (
        "package.code_hash",
        "lowercase hex BLAKE3 digest of the install script",
    ),
    (
        "package.script",
        "install script body shown as code data and bound by code hash",
    ),
    (
        "package.manifest_json",
        "JSON-encoded manifest body shown as data",
    ),
    (
        "source.language",
        "language tag of the source block shown as code data",
    ),
    (
        "source.text",
        "source code body shown as data on install cards",
    ),
    ("kind", "closed card kind discriminator"),
    ("default", "option id; must equal one options[].id"),
    ("urgency", "closed token low|normal|high"),
    ("on_expiry", "closed token deny"),
    ("late_execution", "closed token execute|notify_only"),
    (
        "dedup_key",
        "deduplication key matched verbatim in store queries",
    ),
    (
        "requester_ref",
        "correlation reference (printable ASCII only), returned verbatim",
    ),
    (
        "picks_digest",
        "opaque requester digest echoed verbatim; never changed",
    ),
    (
        "args_digest",
        "digest string compared by requester; explicitly left untouched",
    ),
    (
        "session_ref",
        "session reference identifier (id), not free display prose",
    ),
    (
        "parent_session_ref",
        "parent session reference identifier (id)",
    ),
    (
        "preview_digest",
        "SHA-256 hex digest of temporary preview label and text",
    ),
    (
        "applies_to",
        "lowercase [a-z0-9_] token mapped by readers to fixed wording",
    ),
    (
        "options[].id",
        "option id matched by answers and default; controls refused",
    ),
    (
        "options[].effect",
        "effect token deciding grant/decline/choose semantics",
    ),
    (
        "options[].grant_id",
        "grant id (refused on ordinary filings; grant kinds only)",
    ),
    (
        "options[].group",
        "closed enum value \"danger\", fixed string",
    ),
    (
        "options[].duration",
        "closed enum value hour|lasting on grant options, fixed string",
    ),
    (
        "target.kind",
        "target type slug (app, machine, site, tool), not display label",
    ),
    (
        "comparison.rows[].change",
        "lowercase ASCII [a-z_] token; grammar forbids hidden characters",
    ),
    (
        "card_picks.sections[].key",
        "ASCII token [a-z0-9_.-] naming the section in selections",
    ),
    ("card_picks.sections[].kind", "ASCII token [a-z0-9_.-]"),
    (
        "card_picks.sections[].item_noun",
        "lowercase ASCII words with spaces; left as filed with picks_digest",
    ),
    (
        "card_picks.sections[].provider_module",
        "ASCII token [a-z0-9_.-]",
    ),
    ("card_picks.sections[].reads", "ASCII token [a-z0-9_.-]"),
    (
        "card_picks.sections[].options[].id",
        "ASCII token [a-z0-9_.-]; answers select by this id",
    ),
    (
        "card_picks.sections[].options[].in",
        "the id of another option in the section",
    ),
    ("changed_by[].module_id", "matches the plan's module id"),
    ("changed_by[].path", "matches the plan's setting path"),
    ("changed_by[].project_id", "matches the plan's project id"),
    (
        "changed_by[].authors[].agent_id",
        "ASCII agent id for app name lookup",
    ),
    (
        "changed_by[].authors[].by",
        "ASCII [a-z_] word, not display prose",
    ),
];

fn collect_classified(
    value: &Value,
    path: &str,
    excluded_subtrees: &BTreeSet<&str>,
    strings: &mut BTreeSet<String>,
    subtrees: &mut BTreeSet<String>,
) {
    if excluded_subtrees.contains(path) {
        subtrees.insert(path.to_owned());
        return;
    }
    match value {
        Value::String(_) => {
            strings.insert(path.to_owned());
        }
        Value::Array(items) => {
            for item in items {
                collect_classified(
                    item,
                    &format!("{path}[]"),
                    excluded_subtrees,
                    strings,
                    subtrees,
                );
            }
        }
        Value::Object(map) => {
            for (key, val) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                collect_classified(val, &child, excluded_subtrees, strings, subtrees);
            }
        }
        _ => {}
    }
}

#[test]
fn every_serialized_string_member_is_classified() {
    let excluded_names: BTreeSet<&str> = EXCLUDED_SUBTREES.iter().map(|(p, _)| *p).collect();
    let reason_count_ok = EXCLUDED_SUBTREES.iter().all(|(_, r)| !r.is_empty())
        && EXCLUDED_LEAVES.iter().all(|(_, r)| !r.is_empty());
    assert!(reason_count_ok, "every exclusion needs a reason");

    // Serialize real decoded ordinary filings, so skip_serializing_if rules apply.
    let mut real_merged = serde_json::Map::new();
    for body in [
        rich_package_body(),
        flow_install_body(),
        flow_decision_body(),
        consent_with_words(),
    ] {
        let decoded = ConsentRequest::decode(body).unwrap();
        let Value::Object(map) = serde_json::to_value(decoded).unwrap() else {
            unreachable!()
        };
        real_merged.extend(map);
    }
    let mut transient_body = consent_body();
    transient_body["transient_preview"] = json!({"label": "Draft", "text": "body"});
    let (transient_request, _) = ConsentRequest::decode_filing(transient_body).unwrap();
    real_merged.insert(
        "preview_digest".into(),
        serde_json::to_value(&transient_request).unwrap()["preview_digest"].clone(),
    );
    let config = ConsentRequest::decode(config_plan_with_authors()).unwrap();
    let mut config = serde_json::to_value(config).unwrap();
    for member in ["changed_by", "answer_words"] {
        real_merged.insert(member.into(), config[member].take());
    }

    let mut real_strings = BTreeSet::new();
    let mut real_subtrees = BTreeSet::new();
    collect_classified(
        &Value::Object(real_merged.clone()),
        "",
        &excluded_names,
        &mut real_strings,
        &mut real_subtrees,
    );

    let non_ordinary_only: BTreeSet<&str> = [
        "config_plan",
        "grant",
        "sandbox_escape",
        "secret_use",
        "vault_access",
        "vault_recovery_passkey",
    ]
    .into_iter()
    .collect();
    let expected_real_strings: BTreeSet<String> = COVERED
        .iter()
        .map(|s| s.to_string())
        .chain(
            EXCLUDED_LEAVES
                .iter()
                .map(|(p, _)| (*p).to_owned())
                .filter(|p| p != "options[].grant_id" && p != "options[].duration"),
        )
        .collect();
    assert_eq!(
        real_strings, expected_real_strings,
        "every string member of the decoded filings must be listed as covered or excluded"
    );
    let expected_real_subtrees: BTreeSet<String> = excluded_names
        .iter()
        .filter(|name| !non_ordinary_only.contains(*name))
        .map(|s| s.to_string())
        .collect();
    assert_eq!(real_subtrees, expected_real_subtrees);

    // Add the remaining serialized fields of ConsentRequest (present on dedicated
    // kinds or refused on ordinary cards) so every struct member is listed once.
    for name in &non_ordinary_only {
        real_merged.insert((*name).to_owned(), json!({"excluded": true}));
    }
    if let Some(options) = real_merged.get_mut("options").and_then(Value::as_array_mut) {
        for option in options {
            option["grant_id"] = json!("grant-id");
            option["duration"] = json!("hour");
        }
    }
    let mut all_strings = BTreeSet::new();
    let mut all_subtrees = BTreeSet::new();
    collect_classified(
        &Value::Object(real_merged),
        "",
        &excluded_names,
        &mut all_strings,
        &mut all_subtrees,
    );
    let expected_all_strings: BTreeSet<String> = COVERED
        .iter()
        .map(|s| s.to_string())
        .chain(EXCLUDED_LEAVES.iter().map(|(p, _)| (*p).to_owned()))
        .collect();
    assert_eq!(all_strings, expected_all_strings);
    let expected_all_subtrees: BTreeSet<String> =
        excluded_names.iter().map(|s| s.to_string()).collect();
    assert_eq!(all_subtrees, expected_all_subtrees);
}

#[test]
fn cingulate_grant_clean_text_set_equals_strict_name_set() {
    use cingulate_grant::{
        Action, Decision, Effect, GrantInput, GrantPayload, Holder, RecordFacts, Resource,
        ResourceKind, RowInput, Subject, SubjectKind,
    };

    const GRANT_ID: &str = "00112233445566778899aabbccddeeff";
    const COMPUTER_A: &str = "123456789012345678901234567890aa";
    const COMPUTER_B: &str = "123456789012345678901234567890ab";
    const COMPUTER_C: &str = "abcd1234000000000000000000000000";

    let input = GrantInput {
        grant_id: GRANT_ID.into(),
        issuer: "example-guard".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent|a%".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Connection,
                destination: None,
                id: "mail|a".into(),
            },
            resource: Some(Resource {
                kind: ResourceKind::MailDomain,
                key: "*".into(),
                label: "Example mail".into(),
            }),
            actions: vec![Action {
                id: "mail.read".into(),
                definition_digest: "de".repeat(32),
                label: "Read mail".into(),
                effect: Effect::Read,
            }],
            groups: vec![],
            methods: None,
        }],
        computers: vec![COMPUTER_A.into(), COMPUTER_B.into(), COMPUTER_C.into()],
        expires_at_ms: Some(2000),
        replaces: vec!["ff".repeat(16)],
    };
    let encoded = GrantPayload::encode(input, 1000).unwrap();
    let baseline: Value = serde_json::from_slice(encoded.canonical_bytes()).unwrap();
    let computers = [
        COMPUTER_A.to_owned(),
        COMPUTER_B.to_owned(),
        COMPUTER_C.to_owned(),
    ];

    let accepts = |pointer: &str, label: String| -> bool {
        let mut value = baseline.clone();
        *value.pointer_mut(pointer).unwrap() = json!(label);
        let bytes = serde_jcs::to_vec(&value).unwrap();
        let digest = format!("{:x}", Sha256::digest(&bytes));
        match GrantPayload::decode(
            &bytes,
            RecordFacts {
                id: GRANT_ID,
                computers: &computers,
                payload_digest: &digest,
                issued_at_ms: 1000,
            },
        ) {
            Ok(_) => true,
            Err(error) => {
                assert_eq!(error.code, "invalid_field", "unexpected refusal {error:?}");
                assert!(
                    error.field.ends_with("label"),
                    "refused at {} rather than label",
                    error.field
                );
                false
            }
        }
    };

    let mut strict_chars = Vec::new();
    for scalar in 0..=0x10ffff {
        if let Some(c) = char::from_u32(scalar).filter(|&c| is_strict_name_hidden(c)) {
            strict_chars.push(c);
        }
    }
    assert!(!strict_chars.is_empty());

    for pointer in ["/rows/0/actions/0/label", "/rows/0/resource/label"] {
        assert!(accepts(pointer, "Plain label".into()));
        for &c in &strict_chars {
            assert!(
                !accepts(pointer, format!("a{c}b")),
                "cingulate-grant must refuse strict character U+{:04X}",
                u32::from(c)
            );
        }
        // Format characters outside the strict set (joiners, ZWSP, soft hyphen,
        // word joiners, BOM) and non-control spaces must stay accepted there.
        for c in [
            '\u{200b}',
            '\u{200c}',
            '\u{200d}',
            '\u{00ad}',
            '\u{2060}',
            '\u{2064}',
            '\u{feff}',
            '\u{180e}',
            '\u{fe0f}',
            '\u{e0067}',
            ' ',
            'é',
            'א',
            'م',
        ] {
            assert!(!is_strict_name_hidden(c));
            assert!(
                accepts(pointer, format!("a{c}b")),
                "cingulate-grant accepts non-strict character U+{:04X}",
                u32::from(c)
            );
        }
    }
}
