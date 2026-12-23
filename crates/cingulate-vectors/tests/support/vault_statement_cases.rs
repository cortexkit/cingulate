//! The invented inputs of the vault statement samples: statements that are read,
//! envelopes that are built, and what is refused.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use cingulate_statements::{Device, Duration, Statement};
use serde_json::{json, Value};

use super::Request;

const VAULT: &str = "fed-computer:22222222222222222222222222222222";
const ASKING: &str = "fed-computer:11111111111111111111111111111111";
pub const PAIRING: &str = "11111111111111111111111111111111";
pub const APPROVAL_KEY: &str = "abababababababababababababababababababababababababababababababab";
const INCARNATION: &str = "00000000000000000000000000000149";
pub const NOW: u64 = 1_700_000_000_000;
const END: u64 = NOW + 600_000;

/// `base` with the members of `changes`; a `null` removes one.
fn with(base: &Value, changes: Value) -> Value {
    let mut result = base.clone();
    let members = result.as_object_mut().unwrap();
    for (key, value) in changes.as_object().unwrap() {
        if value.is_null() {
            members.remove(key);
        } else {
            members.insert(key.clone(), value.clone());
        }
    }
    result
}

pub fn b64(value: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(value).unwrap())
}

fn secret(name: &str, kind: &str) -> Value {
    json!({"name": name, "kind": kind, "incarnation": INCARNATION})
}

fn host() -> Value {
    json!({"host": "x.test", "path_prefix": "/repos/a", "location": "header:X-Api-Key"})
}

fn several_rules() -> Value {
    json!({"rules": [{"host": "*.y.test", "path_prefix": ""}, {"host": "x.test", "path_prefix": "/repos/a"}],
        "location": "header:X-Api-Key"})
}

fn any_host_below() -> Value {
    json!({"rules": [{"host": "*.y.test", "path_prefix": ""}], "location": "authorization_bearer"})
}

fn several_origins() -> Value {
    json!({"origins": ["https://a.test", "https://b.test"]})
}

fn agent(version: u8) -> Value {
    let base = json!({
        "v": format!("ck-secret-use-statement/v{version}"),
        "request_id": "01HF7YAT000000000000000001",
        "member_id": VAULT,
        "scope": {"owner": "reserved:prefrontal-core", "kind": "head", "ref": "H", "epoch": 7},
        "agent_id": "agent-A",
        "coverage": "scope",
        "secret": secret("key", "agent_api_key"),
        "use": host(),
        "durations": ["once", "hour", "session", "permanent"],
        "request_expires_at_ms": END,
    });
    match version {
        2 => with(&base, json!({"asking_member_id": ASKING})),
        3 => with(&base, json!({"use": several_rules()})),
        4 => with(
            &base,
            json!({"mode": "fleet", "durations": ["once", "session"]}),
        ),
        _ => base,
    }
}

fn local(version: u8, program: &str) -> Value {
    let base = json!({
        "v": format!("ck-secret-local-use-statement/v{version}"),
        "request_id": "01HF7YAT000000000000000005",
        "member_id": VAULT,
        "scope": {"owner": "reserved:prefrontal-core", "kind": "head", "ref": "H", "epoch": 7},
        "agent_id": "agent-A",
        "coverage": "scope",
        "program": program,
        "workdir": "/home/alice",
        "durations": ["once"],
        "request_expires_at_ms": END,
    });
    let base = if version == 2 {
        with(&base, json!({"mode": "fleet"}))
    } else {
        base
    };
    if program == "sudo" {
        with(
            &base,
            json!({"use": "sudo_password", "target": {"user": "root"}, "command": "apt upgrade",
                "secret": secret("sudo", "local_program"), "purpose": "update packages",
                "expects": "password prompt", "undoable": "no"}),
        )
    } else {
        with(
            &base,
            json!({"use": "ssh_sign", "target": {"user": "alice", "host": "x.test", "port": 22},
                "command": "ssh server", "key": {"credential_id": "signing:agent:ssh",
                    "incarnation": INCARNATION,
                    "fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}),
        )
    }
}

fn automation(family: &str, version: u8, n: u8) -> Value {
    json!({
        "v": format!("ck-secret-{family}-statement/v{version}"),
        "request_id": format!("01HF7YAT0000000000000000{n:02}"),
        "member_id": VAULT,
        "flow": {"flow_id": "daily-fetch", "version": 7, "install_id": "install-A",
            "code_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
        "use": with(&host(), json!({"methods": ["GET", "POST"]})),
        "durations": ["version"],
        "request_expires_at_ms": END,
    })
}

fn flow(version: u8) -> Value {
    let base = with(
        &automation("flow", version, 11),
        json!({"secret": secret("key", "agent_api_key")}),
    );
    match version {
        2 => with(&base, json!({"asking_member_id": ASKING})),
        3 => with(
            &base,
            json!({"use": with(&several_rules(), json!({"methods": ["GET"]}))}),
        ),
        _ => base,
    }
}

fn credential(version: u8) -> Value {
    with(
        &automation("flow-credential", version, 12),
        json!({"credential": {"id": "github", "incarnation": INCARNATION, "name": "GitHub key"},
            "mode": (version == 2).then_some("fleet")}),
    )
}

fn connection(version: u8) -> Value {
    with(
        &automation("flow-connect", version, 13),
        json!({"connect": {"connect_ref": "mail-1", "name": "Work mail", "provider": "Example Mail"},
            "mode": (version == 2).then_some("fleet")}),
    )
}

fn access() -> Value {
    json!({
        "v": "ck-vault-access-statement/v1",
        "request_id": "ab".repeat(32),
        "op_sha256": "cd".repeat(32),
        "computer": VAULT,
        "kind": "enroll",
        "principal": "enrolled:garden",
        "proposed_name": "garden-app",
        "final_name": "garden",
        "display_name": "Garden",
        "grants": [{"selector_kind": "category", "selector": "embedding-provider", "operation": "read"},
            {"selector_kind": "exact", "selector": "signing:garden", "operation": "list"}],
        "issued_at_ms": NOW,
        "expires_at_ms": NOW + 3_600_000,
    })
}

fn access_grant() -> Value {
    with(
        &access(),
        json!({"kind": "grant", "proposed_name": null, "final_name": null, "display_name": null,
            "grants": [{"selector_kind": "exact", "selector": "signing:garden", "operation": "read"}]}),
    )
}

pub fn statements() -> Vec<(&'static str, Value)> {
    let login = secret("login", "site_login");
    let origin = json!({"origin": "https://x.test"});
    vec![
        ("use-v1-api-key", agent(1)),
        (
            "use-v1-login",
            with(&agent(1), json!({"secret": login, "use": origin})),
        ),
        (
            "use-v1-every-path",
            with(
                &agent(1),
                json!({"use": {"host": "x.test", "path_prefix": "", "location": "query:api_key"}}),
            ),
        ),
        (
            "use-v1-fonso-and-workers",
            with(
                &agent(1),
                json!({"coverage": "agent_and_workers", "durations": ["permanent"]}),
            ),
        ),
        ("use-v1-worker-without-fonso", {
            let mut statement = with(
                &agent(1),
                json!({"scope": {"owner": "reserved:prefrontal-core", "kind": "worker", "ref": "W", "epoch": 1}}),
            );
            statement["agent_id"] = Value::Null;
            statement
        }),
        ("use-v2-asked-from-another-computer", agent(2)),
        ("use-v3-several-rules", agent(3)),
        (
            "use-v3-any-host-below-a-domain",
            with(
                &agent(3),
                json!({"use": any_host_below(), "asking_member_id": ASKING}),
            ),
        ),
        (
            "use-v3-several-origins",
            with(
                &agent(3),
                json!({"secret": login, "use": several_origins()}),
            ),
        ),
        ("use-v4-api-key", agent(4)),
        (
            "use-v4-several-rules",
            with(&agent(4), json!({"use": several_rules()})),
        ),
        (
            "use-v4-login",
            with(&agent(4), json!({"secret": login, "use": origin})),
        ),
        ("local-v1-sudo", local(1, "sudo")),
        (
            "local-v1-ssh-older-vault",
            with(
                &local(1, "ssh"),
                json!({"durations": ["once", "hour", "session"]}),
            ),
        ),
        (
            "local-v1-ssh-asked-from-another-computer",
            with(&local(1, "ssh"), json!({"asking_member_id": ASKING})),
        ),
        ("local-v2-sudo", local(2, "sudo")),
        ("local-v2-ssh", local(2, "ssh")),
        ("flow-v1-api-key", flow(1)),
        (
            "flow-v1-login",
            with(&flow(1), json!({"secret": login, "use": origin})),
        ),
        ("flow-v2-on-another-computer", flow(2)),
        ("flow-v3-several-rules", flow(3)),
        (
            "flow-v3-any-host-below-a-domain",
            with(
                &flow(3),
                json!({"use": with(&any_host_below(), json!({"methods": ["GET"]}))}),
            ),
        ),
        (
            "flow-v3-several-origins",
            with(
                &flow(3),
                json!({"secret": login, "use": several_origins(), "asking_member_id": ASKING}),
            ),
        ),
        ("flow-credential-v1", credential(1)),
        ("flow-credential-v2", credential(2)),
        ("flow-connect-v1", connection(1)),
        (
            "flow-connect-v1-login",
            with(&connection(1), json!({"use": origin})),
        ),
        ("flow-connect-v2", connection(2)),
        ("vault-access-enroll", access()),
        (
            "vault-access-enroll-without-grants",
            with(
                &access(),
                json!({"computer": null, "display_name": null, "grants": []}),
            ),
        ),
        ("vault-access-grant", access_grant()),
        // The vault decides who may read such an id; a reader never refuses it.
        (
            "vault-access-to-a-reserved-id",
            with(
                &access_grant(),
                json!({"grants": [{"selector_kind": "exact", "selector": "signing:bus-leaf:v1", "operation": "read"}]}),
            ),
        ),
    ]
}

pub fn item(statement: &Value) -> Value {
    json!({"request_id": statement["request_id"], "statement_b64url": b64(statement)})
}

fn numbered(statement: &Value, n: u8) -> Value {
    with(
        statement,
        json!({"request_id": format!("01HF7YAT0000000000000000{n:02}")}),
    )
}

fn three() -> Vec<Value> {
    let login =
        json!({"secret": secret("login", "site_login"), "use": {"origin": "https://x.test"}});
    vec![
        numbered(&agent(1), 1),
        numbered(&with(&agent(1), login), 2),
        numbered(
            &with(
                &agent(1),
                json!({"secret": secret("other-key", "agent_api_key"), "durations": ["once"]}),
            ),
            3,
        ),
    ]
}

pub fn envelopes() -> Vec<(String, Request)> {
    let mut cases = Vec::new();
    let ssh = with(
        &local(1, "ssh"),
        json!({"durations": ["once", "hour", "session"]}),
    );
    for (name, statement) in [
        ("use-v1", agent(1)),
        ("use-v2", agent(2)),
        ("use-v3", agent(3)),
        ("use-v4", agent(4)),
        ("local-v1-ssh", ssh),
        ("local-v1-sudo", local(1, "sudo")),
        ("local-v2-ssh", local(2, "ssh")),
        ("local-v2-sudo", local(2, "sudo")),
        ("flow-v1", flow(1)),
        ("flow-v2", flow(2)),
        ("flow-v3", flow(3)),
        ("flow-credential-v1", credential(1)),
        ("flow-credential-v2", credential(2)),
        ("flow-connect-v1", connection(1)),
        ("flow-connect-v2", connection(2)),
    ] {
        let offered = Statement::decode_b64url(&b64(&statement)).unwrap();
        for duration in offered.durations() {
            cases.push((
                format!("{name}-{}", duration.as_str()),
                Request::new(vec![statement.clone()], *duration),
            ));
        }
    }
    cases.push((
        "vault-access-enroll".into(),
        Request::vault_access(access()),
    ));
    cases.push((
        "vault-access-grant".into(),
        Request::vault_access(access_grant()),
    ));
    cases.push((
        "two-of-three-statements".into(),
        Request {
            allowed: vec![0, 1],
            ..Request::new(three(), Duration::Session)
        },
    ));
    cases.push((
        "automation-with-a-secret-a-saved-key-and-a-connection".into(),
        Request::new(
            vec![flow(1), credential(1), connection(1)],
            Duration::Version,
        ),
    ));
    cases.push((
        "fleet-automation-with-a-saved-key-and-a-connection".into(),
        Request::new(vec![credential(2), connection(2)], Duration::Version),
    ));
    cases
}

/// Statements that must be refused, as the exact text of their bytes.
pub fn refused_statements() -> Vec<(&'static str, String)> {
    let text =
        |statement: Value| String::from_utf8(serde_jcs::to_vec(&statement).unwrap()).unwrap();
    let v1 = text(agent(1));
    let mut null_mode = agent(4);
    null_mode["mode"] = Value::Null;
    let mut null_asking = agent(1);
    null_asking["asking_member_id"] = Value::Null;
    vec![
        (
            "a-deletion-is-not-read-by-this-version",
            text(
                json!({"v": "ck-secret-delete-statement/v1", "request_id": "01HF7YAT000000000000000001",
                "member_id": VAULT, "secret": secret("key", "agent_api_key"),
                "request_expires_at_ms": END}),
            ),
        ),
        (
            "an-unknown-version",
            text(with(&agent(1), json!({"v": "ck-secret-use-statement/v5"}))),
        ),
        ("not-json", "secret".into()),
        ("a-space-between-members", v1.replacen(',', ", ", 1)),
        ("a-line-feed-at-the-end", format!("{v1}\n")),
        (
            "the-same-member-twice",
            v1.replacen('{', "{\"agent_id\":\"agent-A\",", 1),
        ),
        (
            "an-escape-that-canonical-json-writes-differently",
            v1.replacen("agent-A", "agent-\\u0041", 1),
        ),
        (
            "a-number-above-2-53-minus-1",
            v1.replacen(&END.to_string(), "9007199254740992", 1),
        ),
        ("a-fraction", v1.replacen(&END.to_string(), "1.5", 1)),
        (
            "an-unknown-member",
            text(with(&agent(1), json!({"note": "hello"}))),
        ),
        (
            "an-unknown-member-of-use",
            text(with(
                &agent(1),
                json!({"use": with(&host(), json!({"methods": ["GET"]}))}),
            )),
        ),
        (
            "a-missing-member",
            text(with(&agent(1), json!({"coverage": null}))),
        ),
        ("null-instead-of-no-asking-computer", text(null_asking)),
        ("null-instead-of-the-fleet-mode", text(null_mode)),
        (
            "version-1-names-an-asking-computer",
            text(with(&agent(1), json!({"asking_member_id": ASKING}))),
        ),
        (
            "version-2-names-no-asking-computer",
            text(with(&agent(2), json!({"asking_member_id": null}))),
        ),
        (
            "the-vault-asks-itself",
            text(with(&agent(2), json!({"asking_member_id": VAULT}))),
        ),
        (
            "version-1-has-a-list-of-rules",
            text(with(&agent(1), json!({"use": several_rules()}))),
        ),
        (
            "version-3-names-one-host",
            text(with(&agent(3), json!({"use": host()}))),
        ),
        (
            "a-login-destination-for-an-api-key",
            text(with(
                &agent(4),
                json!({"use": {"origin": "https://x.test"}}),
            )),
        ),
        (
            "a-fleet-statement-without-its-mode",
            text(with(&agent(4), json!({"mode": null}))),
        ),
        (
            "a-malformed-request-id",
            text(with(
                &agent(1),
                json!({"request_id": "01hf7yat000000000000000001"}),
            )),
        ),
        (
            "an-unknown-coverage",
            text(with(&agent(1), json!({"coverage": "everyone"}))),
        ),
        (
            "no-durations",
            text(with(&agent(1), json!({"durations": []}))),
        ),
        (
            "a-fleet-statement-for-an-hour",
            text(with(&agent(4), json!({"durations": ["once", "hour"]}))),
        ),
        (
            "a-sudo-password-for-an-hour",
            text(with(&local(1, "sudo"), json!({"durations": ["hour"]}))),
        ),
        (
            "an-automation-for-an-hour",
            text(with(&flow(1), json!({"durations": ["hour"]}))),
        ),
        (
            "a-wildcard-in-version-1",
            text(with(
                &agent(1),
                json!({"use": with(&host(), json!({"host": "*.x.test"}))}),
            )),
        ),
        (
            "rules-out-of-order",
            text(with(
                &agent(3),
                json!({"use": {"location": "authorization_bearer", "rules": [
                    {"host": "x.test", "path_prefix": ""}, {"host": "a.test", "path_prefix": ""}]}}),
            )),
        ),
        (
            "a-rule-without-its-path-prefix",
            text(with(
                &agent(3),
                json!({"use": {"location": "authorization_bearer", "rules": [{"host": "*.y.test"}]}}),
            )),
        ),
        (
            "a-malformed-location",
            text(with(
                &agent(1),
                json!({"use": with(&host(), json!({"location": "cookie:session"}))}),
            )),
        ),
        (
            "an-origin-without-https",
            text(with(
                &agent(1),
                json!({"secret": secret("login", "site_login"), "use": {"origin": "http://x.test"}}),
            )),
        ),
        (
            "methods-out-of-order",
            text(with(
                &flow(1),
                json!({"use": with(&host(), json!({"methods": ["POST", "GET"]}))}),
            )),
        ),
        ("a-malformed-flow-identity", {
            let mut statement = flow(1);
            statement["flow"]["version"] = json!(0);
            text(statement)
        }),
        (
            "a-saved-key-asked-from-another-computer",
            text(with(&credential(1), json!({"asking_member_id": ASKING}))),
        ),
        (
            "an-ssh-signature-with-a-purpose",
            text(with(
                &local(1, "ssh"),
                json!({"purpose": "update packages"}),
            )),
        ),
        (
            "vault-access-for-two-hours",
            text(with(&access(), json!({"expires_at_ms": NOW + 7_200_000}))),
        ),
        (
            "vault-access-under-another-name",
            text(with(&access(), json!({"final_name": "orchard"}))),
        ),
        ("vault-access-with-a-hidden-character", {
            text(with(&access(), json!({"display_name": "Gar\u{202e}den"})))
        }),
    ]
}

pub fn refused_sets() -> Vec<(&'static str, Vec<Value>)> {
    let first = item(&agent(1));
    let mut other_id = first.clone();
    other_id["request_id"] = json!("01HF7YAT000000000000000002");
    let second = |statement: Value| item(&numbered(&statement, 2));
    vec![
        ("no-statement", vec![]),
        (
            "seventeen-statements",
            (1..=17).map(|n| item(&numbered(&agent(1), n))).collect(),
        ),
        ("another-request-id-on-the-entry", vec![other_id]),
        ("the-same-request-twice", vec![first.clone(), first.clone()]),
        (
            "two-vaults",
            vec![
                first.clone(),
                second(with(
                    &agent(1),
                    json!({"member_id": "fed-computer:33333333333333333333333333333333"}),
                )),
            ],
        ),
        (
            "two-asking-computers",
            vec![first.clone(), second(agent(2))],
        ),
        (
            "two-fonsos",
            vec![
                first.clone(),
                second(with(&agent(1), json!({"agent_id": "agent-B"}))),
            ],
        ),
        (
            "a-secret-beside-a-sudo-password",
            vec![first.clone(), second(local(1, "sudo"))],
        ),
        (
            "a-fonso-beside-an-automation",
            vec![first.clone(), second(flow(1))],
        ),
        (
            "a-fleet-statement-beside-a-home-one",
            vec![first, second(agent(4))],
        ),
        ("two-automations", {
            let mut other = connection(1);
            other["flow"]["version"] = json!(8);
            vec![item(&flow(1)), item(&other)]
        }),
        (
            "vault-access-beside-another",
            vec![
                item(&access()),
                item(&with(
                    &access_grant(),
                    json!({"request_id": "ef".repeat(32)}),
                )),
            ],
        ),
        (
            "one-unknown-version-refuses-the-card",
            vec![
                item(&agent(1)),
                second(with(&agent(1), json!({"v": "ck-secret-use-statement/v5"}))),
            ],
        ),
    ]
}

pub fn refused_envelopes() -> Vec<(&'static str, Request)> {
    let once = |statement| Request::new(vec![statement], Duration::Once);
    let cards = || Request::new(three(), Duration::Session);
    vec![
        (
            "an-approval-key-for-a-home-statement",
            Request {
                device: Device::ApprovalKey(APPROVAL_KEY),
                ..once(agent(1))
            },
        ),
        (
            "a-pairing-for-a-fleet-statement",
            Request {
                device: Device::Pairing(PAIRING),
                ..once(agent(4))
            },
        ),
        (
            "an-approval-key-for-vault-access",
            Request {
                device: Device::ApprovalKey(APPROVAL_KEY),
                ..Request::vault_access(access())
            },
        ),
        (
            "an-uppercase-fingerprint",
            Request {
                device: Device::Pairing("ABABABABABABABABABABABABABABABAB"),
                ..once(agent(1))
            },
        ),
        (
            "a-short-approval-key",
            Request {
                device: Device::ApprovalKey(PAIRING),
                ..once(agent(4))
            },
        ),
        ("a-duration-that-one-statement-does-not-offer", cards()),
        (
            "an-hour-for-a-fleet-statement",
            Request::new(vec![agent(4)], Duration::Hour),
        ),
        (
            "nothing-selected",
            Request {
                allowed: vec![],
                ..cards()
            },
        ),
        (
            "a-statement-selected-twice",
            Request {
                allowed: vec![0, 0],
                ..cards()
            },
        ),
        (
            "a-position-outside-the-card",
            Request {
                allowed: vec![3],
                ..cards()
            },
        ),
        (
            "part-of-an-automation",
            Request {
                allowed: vec![0],
                ..Request::new(vec![flow(1), connection(1)], Duration::Version)
            },
        ),
        (
            "issued-at-the-end",
            Request {
                issued_at_ms: END,
                ..once(agent(1))
            },
        ),
        (
            "vault-access-issued-at-the-end",
            Request {
                issued_at_ms: NOW + 3_600_000,
                ..Request::vault_access(access())
            },
        ),
        (
            "a-grant-that-ends-above-2-53-minus-1",
            Request {
                issued_at_ms: (1 << 53) - 600_000,
                ..once(with(
                    &agent(1),
                    json!({"request_expires_at_ms": (1_u64 << 53) - 1}),
                ))
            },
        ),
        ("a-secret-envelope-for-vault-access", once(access())),
        (
            "a-vault-access-envelope-for-a-secret",
            Request::vault_access(agent(1)),
        ),
    ]
}
