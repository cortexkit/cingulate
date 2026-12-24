//! `sign_in`, the button that opens a service's sign-in again: every rule for a
//! filing, at its limit and one past it.

use cingulate_decode::{sign_in::FIELD, ConsentRequest, SignIn};
use serde_json::{json, Value};

const LABEL: &str =
    "sign_in.label must be 1 to 64 characters, nonblank and without control characters";
const ID: &str = "sign_in.id must start with oauth:mcp: and be at most 200 printable ASCII characters without space";
const RESOURCE: &str = "sign_in.resource must be an absolute https URL with a host, at most 2048 printable ASCII characters, without user info or fragment";
const SHAPE: &str =
    "sign_in must be an object with exactly label, provider, id, resource and scopes";
const SCOPE_COUNT: &str = "sign_in.scopes must be an array of 1 to 512 strings";
const SCOPE: &str = "sign_in.scopes entries must be 1 to 256 characters of RFC 6749's scope-token";

fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Cloudflare needs more access",
        "prompt": "Cedar wants to use “Execute”. The sign-in at Cloudflare doesn't allow it yet.",
        "facts": [{"label": "Missing", "value": "workers:write"}],
        "options": [
            {"id": "not_now", "label": "Not now", "effect": "decline"},
            {"id": "dont_ask", "label": "Don't ask again", "effect": "decline"}
        ],
        "default": "not_now",
        "urgency": "normal",
        "on_expiry": "deny",
        "material_damage": false,
        "scope": {"operation": "sign_in"},
        "late_execution": "notify_only",
        "target": {"kind": "service", "label": "Cloudflare"},
        "sign_in": {
            "label": "Add access…",
            "provider": "mcp",
            "id": "oauth:mcp:mcp.cloudflare.com-08594bff",
            "resource": "https://mcp.cloudflare.com/mcp",
            "scopes": ["workers:write", "account:read", "user:read"]
        }
    })
}

fn with(member: &str, value: Value) -> Value {
    let mut body = filing();
    body[FIELD][member] = value;
    body
}

fn accepted(body: Value) -> SignIn {
    ConsentRequest::decode(body)
        .unwrap_or_else(|error| panic!("{error}"))
        .sign_in
        .expect("the button is kept")
}

#[test]
fn only_a_card_with_the_button_names_who_asked() {
    let mut body = filing();
    body["asked_by"] = json!({"agent_id": "agent-cedar"});
    let request = ConsentRequest::decode(body.clone()).unwrap();
    assert_eq!(request.asked_by.unwrap().agent_id, "agent-cedar");
    body.as_object_mut().unwrap().remove(FIELD);
    refused(body, "asked_by is only for a card with sign_in");
}

#[track_caller]
fn refused(body: Value, message: &str) {
    let error = ConsentRequest::decode(body).unwrap_err();
    assert_eq!(error.code, "elicitation_invalid_request", "{error}");
    assert_eq!(error.message, message);
    assert_eq!(error.reason, Some("sign_in_invalid"));
}

#[test]
fn the_button_is_stored_as_filed() {
    let body = filing();
    let request = ConsentRequest::decode(body.clone()).unwrap();
    let stored = serde_json::to_value(&request).unwrap();
    // The scopes keep the filer's order, which isn't alphabetical here.
    assert_eq!(stored[FIELD], body[FIELD]);
    // A stored request is read back with the same type after a restart.
    assert_eq!(
        serde_json::from_value::<ConsentRequest>(stored).unwrap(),
        request
    );
    let mut body = filing();
    body.as_object_mut().unwrap().remove(FIELD);
    let request = ConsentRequest::decode(body).unwrap();
    assert!(serde_json::to_value(request).unwrap().get(FIELD).is_none());
}

#[test]
fn the_object_is_closed() {
    for value in [Value::Null, json!("Add access…"), json!([]), json!({})] {
        let mut body = filing();
        body[FIELD] = value;
        refused(body, SHAPE);
    }
    refused(with("replace", json!(true)), SHAPE);
    for member in ["label", "provider", "id", "resource", "scopes"] {
        let mut body = filing();
        body[FIELD].as_object_mut().unwrap().remove(member);
        refused(body, SHAPE);
        // One missing and one unknown member still count five.
        let mut body = filing();
        body[FIELD].as_object_mut().unwrap().remove(member);
        body[FIELD]["other"] = json!("x");
        refused(body, SHAPE);
    }
}

#[test]
fn only_a_consent_card_whose_options_all_decline_may_carry_it() {
    for kind in [
        "package",
        "flow_install",
        "secret_use",
        "grant",
        "vault_access",
    ] {
        let mut body = filing();
        body["kind"] = json!(kind);
        refused(body, "sign_in requires consent kind");
    }
    for effect in [json!("grant"), json!("choose"), Value::Null] {
        for index in 0..2 {
            let mut body = filing();
            body["options"][index]["effect"] = effect.clone();
            refused(
                body,
                "sign_in requires every options[].effect to be decline",
            );
        }
    }
}

#[test]
fn members_that_belong_to_an_approval_cannot_stand_beside_it() {
    for (member, value) in [
        ("card_picks", json!({"sections": []})),
        ("picks_digest", json!("sha256:1")),
        ("transient_preview", json!({"label": "Draft", "text": "Hi"})),
        ("preview_digest", json!("0")),
        ("require_presence", json!(true)),
        // A member that says nothing is refused too, so a filer notices it.
        ("require_presence", json!(false)),
        ("everyday", json!(true)),
        ("applies_to", json!("every_computer")),
    ] {
        let mut body = filing();
        body[member] = value;
        refused(body, &format!("sign_in cannot be combined with {member}"));
    }
    let mut body = filing();
    body["options"][1]["require_presence"] = json!(true);
    refused(
        body,
        "sign_in cannot be combined with options[].require_presence",
    );
}

#[test]
fn the_label_follows_the_rules_of_an_option_label() {
    // Characters are counted, not bytes.
    let longest = "…".repeat(64);
    assert_eq!(accepted(with("label", json!(longest))).label, longest);
    assert_eq!(accepted(with("label", json!("x"))).label, "x");
    for label in [
        json!("…".repeat(65)),
        json!(""),
        json!("  "),
        json!("Add\naccess"),
        json!("Add\u{7f}access"),
        json!(1),
        Value::Null,
    ] {
        refused(with("label", label), LABEL);
    }
    // Counted before the replacement, which makes the text longer in bytes.
    let mut body = with("label", json!("Add\u{202e}access"));
    body["options"][0]["label"] = json!("Not\u{202e}now");
    let request = ConsentRequest::decode(body).unwrap();
    assert_eq!(request.options[0].label, "Not\u{fffd}now");
    assert_eq!(request.sign_in.unwrap().label, "Add\u{fffd}access");
}

#[test]
fn the_provider_is_exactly_mcp() {
    for provider in [
        json!("MCP"),
        json!("mcp "),
        json!("google"),
        json!(""),
        json!(null),
    ] {
        refused(with("provider", provider), "sign_in.provider must be mcp");
    }
}

#[test]
fn the_id_names_a_saved_mcp_sign_in() {
    let longest = format!("oauth:mcp:{}", "~".repeat(190));
    assert_eq!(accepted(with("id", json!(longest))).id, longest);
    for id in [
        json!(format!("{longest}~")),
        json!(""),
        json!("oauth:mcp"),
        json!("oauth:google:mail"),
        json!("x-oauth:mcp:mail"),
        json!("oauth:mcp:two words"),
        json!("oauth:mcp:line\nbreak"),
        json!("oauth:mcp:\u{7f}"),
        json!("oauth:mcp:münchen"),
        json!(7),
    ] {
        refused(with("id", id), ID);
    }
}

#[test]
fn the_resource_is_an_absolute_https_url() {
    let prefix = "https://mcp.example.com/";
    let longest = format!("{prefix}{}", "a".repeat(2_048 - prefix.len()));
    for resource in [
        longest.as_str(),
        "https://mcp.example.com",
        "https://mcp.example.com:8443/mcp?team=a%20b&mail=a@b",
        "https://[2001:db8::1]/mcp",
        "HTTPS://MCP.example.com/mcp",
    ] {
        // Served as filed: the vault compares the text, so it isn't normalized.
        assert_eq!(
            accepted(with("resource", json!(resource)))
                .resource
                .as_deref(),
            Some(resource)
        );
    }
    let too_long = format!("{longest}a");
    for resource in [
        too_long.as_str(),
        "",
        "mcp.example.com/mcp",
        "/mcp",
        "http://mcp.example.com/mcp",
        "wss://mcp.example.com/mcp",
        "https:mcp.example.com",
        "https:/mcp.example.com",
        "https://",
        "https:///mcp.example.com",
        "https://?team=a",
        "https://user@mcp.example.com/mcp",
        "https://user:secret@mcp.example.com/mcp",
        "https://@mcp.example.com/mcp",
        "https://mcp.example.com/mcp#top",
        "https://mcp.example.com/mcp#",
        "https://mcp.example.com\\@other.example/mcp",
        " https://mcp.example.com/mcp",
        "https://mcp.example.com/a b",
        "https://mcp.example.com/a\tb",
        "https://mcp.example.com/é",
        "https://mcp.example.com:99999/mcp",
        "https://mcp example.com/mcp",
        "https://[2001:db8::1/mcp",
    ] {
        refused(with("resource", json!(resource)), RESOURCE);
    }
    refused(with("resource", json!({"url": prefix})), RESOURCE);
}

#[test]
fn scopes_are_counted_and_bounded_together() {
    let numbered = |count: usize| -> Vec<String> { (0..count).map(|i| format!("s{i}")).collect() };
    assert_eq!(
        accepted(with("scopes", json!(numbered(512)))).scopes,
        numbered(512)
    );
    refused(with("scopes", json!(numbered(513))), SCOPE_COUNT);
    refused(with("scopes", json!([])), SCOPE_COUNT);
    refused(with("scopes", json!("account:read")), SCOPE_COUNT);

    // 64 different scopes of 256 bytes are exactly 16,384 bytes.
    let mut scopes: Vec<String> = (0..64).map(|i| format!("{i:0>256}")).collect();
    assert_eq!(scopes.iter().map(String::len).sum::<usize>(), 16_384);
    accepted(with("scopes", json!(scopes)));
    scopes.push("s".into());
    refused(
        with("scopes", json!(scopes)),
        "sign_in.scopes must be at most 16384 bytes together",
    );
}

#[test]
fn each_scope_is_a_scope_token_and_appears_once() {
    // Every allowed character: %x21 / %x23-5B / %x5D-7E.
    let all: String = (0x21u8..=0x7e)
        .filter(|byte| !matches!(byte, b'"' | b'\\'))
        .map(char::from)
        .collect();
    let longest = "s".repeat(256);
    let scopes = json!([all, longest, "S", "s"]);
    assert_eq!(
        json!(accepted(with("scopes", scopes.clone())).scopes),
        scopes
    );
    for scope in [
        json!(format!("{longest}s")),
        json!(""),
        json!("two words"),
        json!("a\"b"),
        json!("a\\b"),
        json!("a\u{7f}"),
        json!("a\n"),
        json!("é"),
        json!(1),
        Value::Null,
    ] {
        refused(with("scopes", json!(["account:read", scope])), SCOPE);
    }
    refused(
        with(
            "scopes",
            json!(["account:read", "user:read", "account:read"]),
        ),
        "sign_in.scopes entries must be different",
    );
}

const SHAPE_BOTH: &str =
    "sign_in must be an object with exactly label, provider, id and scopes, plus resource for mcp";
const RESOURCE_FORBIDDEN: &str = "sign_in.resource is only for provider mcp";
const SCOPE_COUNT_VAULT: &str = "sign_in.scopes must be an array of 1 to 64 strings";

fn vault_id_message(provider: &str) -> String {
    format!(
        "sign_in.id must be oauth:{provider} or oauth:{provider}:<label> with a nonempty label, at most 200 printable ASCII characters without space"
    )
}

fn vault_filing(provider: &str) -> Value {
    let mut body = filing();
    let id = format!("oauth:{provider}");
    body[FIELD] = json!({
        "label": "Add permission…",
        "provider": provider,
        "id": id,
        "scopes": ["https://www.googleapis.com/auth/gmail.modify"]
    });
    body
}

#[test]
fn google_workspace_and_slack_forms_are_stored_and_served_without_resource() {
    for (provider, id, scopes) in [
        (
            "google-workspace",
            "oauth:google-workspace",
            json!(["https://www.googleapis.com/auth/gmail.modify"]),
        ),
        ("slack", "oauth:slack:acme", json!(["chat:write"])),
    ] {
        let mut body = vault_filing(provider);
        body[FIELD]["id"] = json!(id);
        body[FIELD]["scopes"] = scopes;
        let sign_in = accepted(body.clone());
        assert_eq!(sign_in.provider, provider);
        assert_eq!(sign_in.id, id);
        assert_eq!(sign_in.resource, None);

        let request = ConsentRequest::decode(body.clone()).unwrap();
        let stored = serde_json::to_value(&request).unwrap();
        assert_eq!(stored[FIELD], body[FIELD]);
        assert!(stored[FIELD].get("resource").is_none());
        assert!(!stored[FIELD].to_string().contains("resource"));
        assert_eq!(
            serde_json::from_value::<ConsentRequest>(stored).unwrap(),
            request
        );
    }
}

#[test]
fn resource_is_refused_for_google_workspace_and_slack() {
    for provider in ["google-workspace", "slack"] {
        for resource in [
            json!("https://mail.google.com/mail/u/0"),
            json!("https://slack.com/api"),
            json!("http://example.com"),
            json!(""),
            json!(null),
            json!(7),
        ] {
            let mut body = vault_filing(provider);
            body[FIELD]["resource"] = resource;
            refused(body, RESOURCE_FORBIDDEN);
        }
    }
    // The refusal names the member and never quotes the address that was filed.
    let mut body = vault_filing("google-workspace");
    body[FIELD]["resource"] = json!("https://secret-address.example.com/private");
    let error = ConsentRequest::decode(body).unwrap_err();
    assert!(!error.to_string().contains("secret-address"), "{error}");
}

#[test]
fn mcp_still_requires_a_resource() {
    // Positive control: the ordinary mcp button still carries its address.
    let sign_in = accepted(filing());
    assert_eq!(
        sign_in.resource.as_deref(),
        Some("https://mcp.cloudflare.com/mcp")
    );

    for (member, message) in [
        ("label", SHAPE),
        ("provider", SHAPE),
        ("id", SHAPE),
        ("resource", SHAPE),
        ("scopes", SHAPE),
    ] {
        let mut body = filing();
        body[FIELD].as_object_mut().unwrap().remove(member);
        refused(body, message);
    }
    for resource in [json!(null), json!(""), json!("https://")] {
        refused(with("resource", resource), RESOURCE);
    }
}

#[test]
fn id_belongs_to_its_provider() {
    // Accepted ids: bare and with a nonempty label, at 200 bytes at most.
    for (provider, id) in [
        ("google-workspace", "oauth:google-workspace".to_owned()),
        ("google-workspace", "oauth:google-workspace:work".to_owned()),
        ("slack", "oauth:slack".to_owned()),
        ("slack", "oauth:slack:acme".to_owned()),
        (
            "google-workspace",
            format!(
                "oauth:google-workspace:{}",
                "a".repeat(200 - "oauth:google-workspace:".len())
            ),
        ),
        (
            "slack",
            format!("oauth:slack:{}", "a".repeat(200 - "oauth:slack:".len())),
        ),
    ] {
        let mut body = vault_filing(provider);
        body[FIELD]["id"] = json!(&id);
        assert_eq!(accepted(body).id, id);
    }

    // An id belonging to another provider, or malformed for its own, is refused.
    for (provider, id) in [
        ("google-workspace", "oauth:slack"),
        ("google-workspace", "oauth:slack:acme"),
        ("google-workspace", "oauth:mcp:mcp.cloudflare.com-08594bff"),
        ("google-workspace", "oauth:google"),
        ("google-workspace", "oauth:google-workspacex"),
        ("google-workspace", "oauth:google-workspace:"),
        ("google-workspace", "oauth:google-workspace:two words"),
        ("google-workspace", "oauth:google-workspace:\n"),
        ("google-workspace", "oauth:google-workspace:café"),
        ("slack", "oauth:google-workspace"),
        ("slack", "oauth:google-workspace:work"),
        ("slack", "oauth:mcp:mcp.cloudflare.com-08594bff"),
        ("slack", "oauth:slackx"),
        ("slack", "oauth:slack:"),
    ] {
        let mut body = vault_filing(provider);
        body[FIELD]["id"] = json!(id);
        refused(body, &vault_id_message(provider));
    }
    for provider in ["google-workspace", "slack"] {
        let base = format!("oauth:{provider}:");
        let too_long = format!("{base}{}", "a".repeat(200 - base.len() + 1));
        let mut body = vault_filing(provider);
        body[FIELD]["id"] = json!(too_long);
        refused(body.clone(), &vault_id_message(provider));
        body[FIELD]["id"] = json!(7);
        refused(body, &vault_id_message(provider));
    }

    // mcp still takes only its own prefix.
    for id in ["oauth:google-workspace", "oauth:slack", "oauth:slack:acme"] {
        refused(with("id", json!(id)), ID);
    }
    // A provider outside the three is refused.
    for provider in [
        json!("github"),
        json!("google"),
        json!("Google-Workspace"),
        json!(""),
        Value::Null,
    ] {
        let mut body = vault_filing("google-workspace");
        body[FIELD]["provider"] = provider;
        refused(body, SHAPE);
    }
}

#[test]
fn scopes_have_a_64_limit_for_google_and_slack_and_512_for_mcp() {
    let numbered = |count: usize| -> Vec<String> { (0..count).map(|i| format!("s{i}")).collect() };
    for provider in ["google-workspace", "slack"] {
        let mut body = vault_filing(provider);
        body[FIELD]["scopes"] = json!(numbered(64));
        assert_eq!(accepted(body).scopes, numbered(64));

        for scopes in [json!(numbered(65)), json!([]), json!("chat:write")] {
            let mut body = vault_filing(provider);
            body[FIELD]["scopes"] = scopes;
            refused(body, SCOPE_COUNT_VAULT);
        }

        // Entry and duplicate rules are the same as for mcp.
        let mut body = vault_filing(provider);
        body[FIELD]["scopes"] = json!(["chat:write chat:read"]);
        refused(body.clone(), SCOPE);
        body[FIELD]["scopes"] = json!(["chat:write", "chat:write"]);
        refused(body, "sign_in.scopes entries must be different");
    }
    // 64 different scopes of 256 bytes are exactly 16,384 bytes and still fit.
    let full: Vec<String> = (0..64).map(|i| format!("{i:0>256}")).collect();
    let mut body = vault_filing("google-workspace");
    body[FIELD]["scopes"] = json!(full);
    accepted(body);

    // 512 stays for mcp.
    assert_eq!(
        accepted(with("scopes", json!(numbered(512)))).scopes,
        numbered(512)
    );
    refused(with("scopes", json!(numbered(513))), SCOPE_COUNT);
}

#[test]
fn the_new_forms_keep_the_closed_object_label_and_card_rules() {
    for provider in ["google-workspace", "slack"] {
        for member in ["label", "id", "scopes"] {
            let mut body = vault_filing(provider);
            body[FIELD].as_object_mut().unwrap().remove(member);
            refused(body, SHAPE_BOTH);
        }
        // Without a `provider` member the filer named no provider, so the
        // original shape message answers as it always has.
        let mut body = vault_filing(provider);
        body[FIELD].as_object_mut().unwrap().remove("provider");
        refused(body, SHAPE);
        let mut body = vault_filing(provider);
        body[FIELD]["replace"] = json!(true);
        refused(body, SHAPE_BOTH);
        for bad in [Value::Null, json!("x"), json!([])] {
            let mut body = vault_filing(provider);
            body[FIELD] = bad;
            refused(body, SHAPE);
        }

        let mut body = vault_filing(provider);
        body[FIELD]["label"] = json!("…".repeat(65));
        refused(body, LABEL);

        body = vault_filing(provider);
        body["kind"] = json!("package");
        refused(body, "sign_in requires consent kind");

        body = vault_filing(provider);
        body["options"][0]["effect"] = json!("grant");
        refused(
            body,
            "sign_in requires every options[].effect to be decline",
        );

        for excluded in [
            "card_picks",
            "picks_digest",
            "transient_preview",
            "preview_digest",
            "require_presence",
            "applies_to",
        ] {
            let mut body = vault_filing(provider);
            body[excluded] = json!(true);
            refused(body, &format!("sign_in cannot be combined with {excluded}"));
        }
    }
}

#[test]
fn an_old_stored_sign_in_keeps_its_resource_and_a_new_one_omits_it() {
    // Exact bytes an older version wrote into `record_json.request.sign_in`.
    let old_json = "{\"label\":\"Add access…\",\"provider\":\"mcp\",\"id\":\"oauth:mcp:mcp.cloudflare.com-08594bff\",\"resource\":\"https://mcp.cloudflare.com/mcp\",\"scopes\":[\"workers:write\",\"account:read\"]}";
    let old: SignIn = serde_json::from_str(old_json).unwrap();
    assert_eq!(
        old.resource.as_deref(),
        Some("https://mcp.cloudflare.com/mcp")
    );
    assert_eq!(serde_json::to_string(&old).unwrap(), old_json);

    // A whole stored request from an older version also deserializes as is.
    let stored_request = serde_json::to_value(ConsentRequest::decode(filing()).unwrap()).unwrap();
    assert_eq!(
        stored_request[FIELD]["resource"],
        "https://mcp.cloudflare.com/mcp"
    );
    let loaded: ConsentRequest = serde_json::from_value(stored_request.clone()).unwrap();
    assert_eq!(serde_json::to_value(&loaded).unwrap(), stored_request);

    // A stored google-workspace card has no resource member at all.
    let new_stored =
        serde_json::to_value(ConsentRequest::decode(vault_filing("google-workspace")).unwrap())
            .unwrap();
    assert_eq!(new_stored[FIELD], vault_filing("google-workspace")[FIELD]);
    assert!(new_stored[FIELD].get("resource").is_none());
    let loaded: ConsentRequest = serde_json::from_value(new_stored).unwrap();
    assert_eq!(loaded.sign_in.unwrap().resource, None);
}
