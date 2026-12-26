//! What an app gets to show, and the rules that single members follow.

mod support;

use cingulate_statements::{
    AccessChange, Body, Coverage, Destination, Duration, LocalProgram, Operation, Selector,
    Statement, StatementError, Undoable,
};
use serde_json::{json, Value};
use support::*;

fn read(statement: &str) -> Statement {
    Statement::decode_b64url(&encode(statement.as_bytes())).unwrap()
}

fn error(statement: &str, change: impl FnOnce(&mut Value)) -> StatementError {
    Statement::decode_b64url(&changed(statement, change)).unwrap_err()
}

fn accepted(statement: &str, change: impl FnOnce(&mut Value)) -> Statement {
    Statement::decode_b64url(&changed(statement, change)).unwrap()
}

#[test]
fn a_statement_keeps_and_hashes_the_given_bytes() {
    let statement = read(AGENT_V1);
    assert_eq!(statement.bytes(), AGENT_V1.as_bytes());
    // The digest that the vault publishes for this statement.
    assert_eq!(
        statement.sha256(),
        "de3174feb14cf2e29ec73080df785ee615749d638cc81bed9aae48079d0cb81b"
    );
    assert_eq!(statement.request_id(), "01HF7YAT000000000000000001");
    assert_eq!(statement.expires_at_ms(), 1_700_000_600_000);
}

#[test]
fn a_secret_for_a_fonso_reads_the_same_from_both_ways_of_writing_it() {
    let read_v1 = read(AGENT_V1);
    let Body::AgentSecret(asked) = read_v1.body() else {
        panic!("{read_v1:?}")
    };
    assert_eq!(
        (asked.version, asked.agent_id.as_deref()),
        (1, Some("agent-A"))
    );
    assert_eq!((asked.scope.kind.as_str(), asked.scope.epoch), ("head", 7));
    assert_eq!(asked.coverage, Coverage::Scope);
    assert_eq!(asked.asking_member_id, None);
    assert_eq!(
        asked.durations,
        [
            Duration::Once,
            Duration::Hour,
            Duration::Session,
            Duration::Permanent
        ]
    );
    let Destination::ApiKey {
        rules,
        location,
        methods,
        flat,
    } = &asked.destination
    else {
        panic!("{asked:?}")
    };
    assert_eq!(
        (rules[0].host.as_str(), rules[0].path_prefix.as_str()),
        ("x.test", "/repos/a")
    );
    assert_eq!((rules.len(), location.as_str()), (1, "header:X-Api-Key"));
    assert_eq!((methods, *flat), (&None, true));

    let read_v3 = read(AGENT_V3);
    let Body::AgentSecret(asked) = read_v3.body() else {
        panic!("{read_v3:?}")
    };
    assert_eq!(
        asked.asking_member_id.as_deref(),
        Some("fed-computer:11111111111111111111111111111111")
    );
    let Destination::ApiKey { rules, flat, .. } = &asked.destination else {
        panic!("{asked:?}")
    };
    assert_eq!(
        (rules[0].host.as_str(), rules.len(), *flat),
        ("*.y.test", 2, false)
    );

    let read_v2 = read(AGENT_V2);
    let Body::AgentSecret(asked) = read_v2.body() else {
        panic!("{read_v2:?}")
    };
    assert_eq!(
        asked.destination,
        Destination::Login {
            origins: vec!["https://x.test".into()]
        }
    );
}

#[test]
fn local_programs_automations_and_vault_access_give_typed_facts() {
    let ssh = read(LOCAL_V1);
    let Body::LocalProgram(asked) = ssh.body() else {
        panic!("{ssh:?}")
    };
    assert!(matches!(&asked.program, LocalProgram::Ssh { host, port: 22, .. } if host == "x.test"));
    // New vaults offer only `once` for SSH; this older statement offers more.
    assert_eq!(
        asked.durations,
        [Duration::Once, Duration::Hour, Duration::Session]
    );
    let sudo = read(LOCAL_V2);
    let Body::LocalProgram(asked) = sudo.body() else {
        panic!("{sudo:?}")
    };
    assert!(matches!(
        &asked.program,
        LocalProgram::Sudo { user, undoable: Undoable::No, .. } if user == "root"
    ));

    let key = read(CREDENTIAL_V2);
    let Body::FlowCredential(asked) = key.body() else {
        panic!("{key:?}")
    };
    assert_eq!(
        (asked.credential.name.as_str(), asked.flow.version),
        ("github-key", 7)
    );
    assert!(matches!(
        &asked.destination,
        Destination::ApiKey { methods: Some(methods), .. } if methods == &["GET", "POST"]
    ));
    let connection = read(CONNECT_V1);
    let Body::FlowConnection(asked) = connection.body() else {
        panic!("{connection:?}")
    };
    assert_eq!(asked.connection.provider, "example-mail");
    let secret = read(FLOW_V3);
    let Body::FlowSecret(asked) = secret.body() else {
        panic!("{secret:?}")
    };
    assert_eq!(asked.durations, [Duration::Version]);

    let access = read(ACCESS_V1);
    let Body::VaultAccess(asked) = access.body() else {
        panic!("{access:?}")
    };
    let AccessChange::Enroll {
        final_name, grants, ..
    } = &asked.change
    else {
        panic!("{asked:?}")
    };
    assert_eq!(final_name, "garden");
    assert_eq!(
        grants[0].selector,
        Selector::Category("embedding-provider".into())
    );
    assert_eq!(grants[1].selector, Selector::Exact("signing:garden".into()));
    assert_eq!(
        (grants[0].operation, grants[1].operation),
        (Operation::Read, Operation::List)
    );
    assert!(access.durations().is_empty());
}

#[test]
fn fleet_statements_are_those_with_the_fleet_mode() {
    for (name, statement) in ALL {
        assert_eq!(
            read(statement).is_fleet(),
            value(statement).get("mode").is_some(),
            "{name}"
        );
    }
}

#[test]
fn versions_keep_their_own_form() {
    let rules = value(AGENT_V3)["use"].clone();
    let flat = value(AGENT_V1)["use"].clone();
    // Versions 1 and 2 name one host, version 3 a list; version 4 does either.
    for statement in [AGENT_V1, AGENT_V2] {
        assert_eq!(
            error(statement, |s| s["use"] = rules.clone()),
            StatementError::Form
        );
    }
    assert_eq!(
        error(AGENT_V3, |s| s["use"] = flat.clone()),
        StatementError::Form
    );
    accepted(AGENT_V4, |s| s["use"] = rules.clone());
    // From version 3 on the destination matches the secret's kind.
    accepted(AGENT_V1, |s| s["secret"]["kind"] = json!("site_login"));
    for statement in [AGENT_V3, AGENT_V4] {
        assert_eq!(
            error(statement, |s| s["secret"]["kind"] = json!("site_login")),
            StatementError::Form
        );
    }
    // Only version 1 may leave out who asked, and a vault never asks itself.
    let vault = value(AGENT_V2)["member_id"].clone();
    for (statement, asking) in [
        (
            AGENT_V1,
            json!("fed-computer:11111111111111111111111111111111"),
        ),
        (AGENT_V2, json!("fed-computer:1")),
        (AGENT_V2, vault.clone()),
        (AGENT_V3, vault.clone()),
        (
            AGENT_V4,
            json!("fed-computer:11111111111111111111111111111111"),
        ),
        (LOCAL_V1, vault),
        (
            LOCAL_V2,
            json!("fed-computer:11111111111111111111111111111111"),
        ),
        (
            CREDENTIAL_V1,
            json!("fed-computer:11111111111111111111111111111111"),
        ),
        (
            CONNECT_V2,
            json!("fed-computer:11111111111111111111111111111111"),
        ),
    ] {
        assert_eq!(
            error(statement, |s| s["asking_member_id"] = asking),
            StatementError::Form,
            "{statement}"
        );
    }
    for statement in [AGENT_V4, LOCAL_V2] {
        assert_eq!(
            error(statement, |s| s["mode"] = json!("home")),
            StatementError::Form
        );
        assert_eq!(
            error(statement, |s| s["member_id"] = json!("home")),
            StatementError::Form
        );
    }
    for statement in [AGENT_V1, LOCAL_V1, FLOW_V1, CONNECT_V1] {
        assert_eq!(
            error(statement, |s| s["mode"] = json!("fleet")),
            StatementError::Form
        );
    }
}

/// Pressing the sign-in button is a second right, so it has to stand in what is signed.
#[test]
fn only_a_fleet_statement_for_a_login_covers_signing_in() {
    let signs_in = |statement: &Statement| match statement.body() {
        Body::AgentSecret(body) => body.sign_in,
        _ => unreachable!("a statement for a Fonso's secret"),
    };
    assert!(signs_in(&read(LOGIN_V4)));
    let origins = json!({"origins": ["https://a.test", "https://b.test"]});
    assert!(signs_in(&accepted(LOGIN_V4, |s| s["use"] = origins.clone())));
    for statement in [AGENT_V1, AGENT_V2, AGENT_V3, AGENT_V4] {
        assert!(!signs_in(&read(statement)));
    }
    // An API key has no page, and the other versions never had the member.
    for statement in [AGENT_V1, AGENT_V2, AGENT_V3, AGENT_V4, LOCAL_V1, LOCAL_V2] {
        assert_eq!(
            error(statement, |s| s["sign_in"] = json!(true)),
            StatementError::Form,
            "{statement}"
        );
    }
    assert_eq!(
        error(LOGIN_V4, |s| s["sign_in"] = json!(false)),
        StatementError::Form
    );
}

#[test]
fn a_reader_accepts_a_login_destination_on_a_connection() {
    // The vault gives a connection only host, location, methods and path, while
    // the reader still accepts one origin as it does for a saved key.
    let statement = accepted(CONNECT_V1, |s| {
        s["use"] = json!({"origin": "https://x.test"});
    });
    let Body::FlowConnection(asked) = statement.body() else {
        panic!("{statement:?}")
    };
    assert_eq!(
        asked.destination,
        Destination::Login {
            origins: vec!["https://x.test".into()]
        }
    );
}

#[test]
fn durations_and_coverage_are_those_of_the_version() {
    for (statement, durations) in [
        (AGENT_V1, json!([])),
        (AGENT_V1, json!(["day"])),
        (AGENT_V1, json!(["version"])),
        (AGENT_V4, json!(["once", "permanent"])),
        (LOCAL_V1, json!(["permanent"])),
        (LOCAL_V1, json!(["once", "once"])),
        (LOCAL_V2, json!(["session"])),
        (FLOW_V1, json!(["once"])),
        (CREDENTIAL_V2, json!(["version", "version"])),
        (CONNECT_V1, json!([])),
    ] {
        assert_eq!(
            error(statement, |s| s["durations"] = durations.clone()),
            StatementError::Durations,
            "{durations} in {statement}"
        );
    }
    let wide = accepted(AGENT_V1, |s| {
        s["coverage"] = json!("agent_and_workers");
        s["durations"] = json!(["permanent"]);
    });
    assert!(matches!(
        wide.body(),
        Body::AgentSecret(asked) if asked.coverage == Coverage::AgentAndWorkers
    ));
    for statement in [AGENT_V1, AGENT_V4, LOCAL_V1, LOCAL_V2] {
        assert_eq!(
            error(statement, |s| s["coverage"] = json!("everyone")),
            StatementError::Coverage
        );
    }
}

#[test]
fn a_stored_card_may_break_todays_rules_but_an_app_never_reads_it() {
    for (statement, change, broken) in [
        (
            AGENT_V1,
            json!({"coverage": "everyone"}),
            StatementError::Coverage,
        ),
        (
            AGENT_V4,
            json!({"durations": ["permanent"]}),
            StatementError::Durations,
        ),
        (
            AGENT_V2,
            json!({"use": {"origin": "http://x.test"}}),
            StatementError::Destination("use.origin must be an HTTPS origin"),
        ),
        (
            FLOW_V3,
            json!({"use": {"origins": ["https://a.test"]}}),
            StatementError::Destination("use.origins must contain 2–4 origins"),
        ),
    ] {
        let encoded = changed(statement, |value| {
            for (key, member) in change.as_object().unwrap() {
                value[key] = member.clone();
            }
        });
        assert_eq!(Statement::decode_b64url(&encoded), Err(broken));
        let retained = Statement::decode_retained(&encoded).unwrap();
        assert_eq!(retained.broken, Some(broken));
        assert_eq!(encode(retained.statement.bytes()), encoded);
    }
}

#[test]
fn destinations_methods_and_identities_follow_the_shared_rules() {
    let destination = |error| matches!(error, StatementError::Destination(_));
    for change in [
        json!({"host": "*.x.test", "path_prefix": "", "location": "authorization_bearer"}),
        json!({"host": "x.test", "path_prefix": "repos", "location": "authorization_bearer"}),
        json!({"host": "x.test", "path_prefix": "", "location": "header:Cookie"}),
    ] {
        assert!(destination(error(AGENT_V1, |s| s["use"] = change)));
    }
    // One rule needs a wildcard, and rules are sorted.
    for rules in [
        json!([{"host": "x.test", "path_prefix": ""}]),
        json!([{"host": "x.test", "path_prefix": ""}, {"host": "a.test", "path_prefix": ""}]),
    ] {
        assert!(destination(error(AGENT_V3, |s| s["use"]["rules"] = rules)));
    }
    assert!(matches!(
        error(AGENT_V3, |s| s["use"]["rules"] = json!(["x.test"])),
        StatementError::Rules(_)
    ));
    for methods in [json!([]), json!(["get"]), json!(["POST", "GET"])] {
        assert!(matches!(
            error(CONNECT_V1, |s| s["use"]["methods"] = methods),
            StatementError::Methods(_)
        ));
    }
    for (member, wrong) in [
        ("flow_id", json!("")),
        ("version", json!(0)),
        ("code_hash", json!("AB")),
        ("install_id", json!("é")),
    ] {
        assert_eq!(
            error(FLOW_V1, |s| s["flow"][member] = wrong),
            StatementError::Flow,
            "{member}"
        );
    }
    for (statement, tag) in [
        (FLOW_V2, "ck-secret-flow-statement/v2"),
        (FLOW_V2, "ck-secret-use-statement/v2"),
        (FLOW_V3, "ck-secret-flow-statement/v3"),
        (FLOW_V3, "ck-secret-use-statement/v3"),
    ] {
        assert_eq!(
            error(statement, |s| s["flow"]["flow_id"] = json!(tag)),
            StatementError::Form,
            "{tag}"
        );
    }
    accepted(FLOW_V1, |s| {
        s["flow"]["flow_id"] = json!("ck-secret-flow-statement/v2")
    });
    for (name, statement) in ALL {
        let expected = if name == "ACCESS_V1" {
            StatementError::VaultAccess("request_id")
        } else {
            StatementError::RequestId
        };
        assert_eq!(
            error(statement, |s| s["request_id"] = json!("not-an-id")),
            expected
        );
    }
}

#[test]
fn vault_access_follows_its_grammar() {
    let grant = |statement: &mut Value| {
        for member in ["proposed_name", "final_name", "display_name"] {
            statement.as_object_mut().unwrap().remove(member);
        }
        statement["kind"] = json!("grant");
        statement["grants"].as_array_mut().unwrap().truncate(1);
    };
    let one = accepted(ACCESS_V1, grant);
    assert!(matches!(
        one.body(),
        Body::VaultAccess(asked) if matches!(asked.change, AccessChange::Grant(_))
    ));
    type Change = fn(&mut Value);
    let changes: [(Change, &str); 9] = [
        (|s| s["op_sha256"] = json!("AB"), "op_sha256"),
        (|s| s["computer"] = json!("home"), "computer"),
        (
            |s| s["expires_at_ms"] = json!(1_700_003_600_001_u64),
            "statement lifetime",
        ),
        (|s| s["principal"] = json!("direct"), "principal"),
        (|s| s["proposed_name"] = json!("G"), "proposed_name"),
        (
            |s| s["final_name"] = json!("orchard"),
            "final_name must match the enrolled principal",
        ),
        (
            |s| s["display_name"] = json!("Gar\u{202e}den"),
            "display_name",
        ),
        (
            |s| s["kind"] = json!("grant"),
            "enrollment fields on a grant",
        ),
        (|s| s["grants"][1]["selector"] = json!(""), "grant selector"),
    ];
    for (change, problem) in changes {
        assert_eq!(
            error(ACCESS_V1, change),
            StatementError::VaultAccess(problem)
        );
    }
    accepted(ACCESS_V1, |s| {
        // Which program may read a reserved id is for the vault to decide.
        s["grants"][1]["selector"] = json!("signing:bus-leaf:v1")
    });
    let many = |s: &mut Value| s["grants"] = json!(vec![s["grants"][0].clone(); 5]);
    assert_eq!(
        error(ACCESS_V1, many),
        StatementError::VaultAccess("enrollment grants count")
    );
    // A one-word object is how some encoders write an enum; the vault never does.
    assert_eq!(
        error(ACCESS_V1, |s| s["kind"] = json!({"enroll": null})),
        StatementError::Members
    );
}

/// Every statement that can name an API key, and whether that version writes the
/// use as a list of rules.
const KEY_STATEMENTS: [(&str, &str, bool); 11] = [
    ("AGENT_V1", AGENT_V1, false),
    ("AGENT_V2", AGENT_V2, false),
    ("AGENT_V3", AGENT_V3, true),
    ("AGENT_V4", AGENT_V4, false),
    ("FLOW_V1", FLOW_V1, false),
    ("FLOW_V2", FLOW_V2, false),
    ("FLOW_V3", FLOW_V3, true),
    ("CREDENTIAL_V1", CREDENTIAL_V1, false),
    ("CREDENTIAL_V2", CREDENTIAL_V2, false),
    ("CONNECT_V1", CONNECT_V1, false),
    ("CONNECT_V2", CONNECT_V2, false),
];

fn with_use(name: &str, statement: &str, written: Value) -> String {
    changed(statement, |s| {
        if let Some(secret) = s.get_mut("secret") {
            secret["kind"] = json!("agent_api_key");
        }
        s["use"] = written;
        s["use"]["location"] = json!("authorization_bearer");
        if !name.starts_with("AGENT") {
            s["use"]["methods"] = json!(["GET"]);
        }
    })
}

fn rules_of(encoded: &str) -> Vec<(Option<u16>, String)> {
    let statement = Statement::decode_b64url(encoded).unwrap();
    let destination = match statement.body() {
        Body::AgentSecret(body) => &body.destination,
        Body::FlowSecret(body) => &body.destination,
        Body::FlowCredential(body) => &body.destination,
        Body::FlowConnection(body) => &body.destination,
        other => panic!("{other:?}"),
    };
    let Destination::ApiKey { rules, .. } = destination else {
        panic!("{destination:?}")
    };
    rules.iter().map(|rule| (rule.port, rule.text())).collect()
}

#[test]
fn every_version_reads_ports_and_addresses_and_writes_them_out() {
    let list = json!({"rules": [
        {"host": "192.0.2.10", "path_prefix": ""},
        {"host": "2001:db8::1", "path_prefix": "/v1", "port": 8443},
        {"host": "nas.home.example", "path_prefix": "", "port": 80},
        {"host": "nas.home.example", "path_prefix": ""},
        {"host": "nas.home.example", "path_prefix": "", "port": 8443},
    ]});
    let listed = [
        (None, "192.0.2.10"),
        (Some(8443), "[2001:db8::1]:8443/v1"),
        (Some(80), "nas.home.example:80"),
        (None, "nas.home.example"),
        (Some(8443), "nas.home.example:8443"),
    ]
    .map(|(port, text)| (port, text.to_owned()));
    for (name, statement, extended) in KEY_STATEMENTS {
        // Version 4 writes either way.
        if extended || name == "AGENT_V4" {
            assert_eq!(rules_of(&with_use(name, statement, list.clone())), listed);
        }
        if extended {
            continue;
        }
        for (written, port, text) in [
            (
                json!({"host": "nas.home.example", "path_prefix": "/api", "port": 8443}),
                Some(8443),
                "nas.home.example:8443/api",
            ),
            (
                json!({"host": "192.0.2.10", "path_prefix": ""}),
                None,
                "192.0.2.10",
            ),
            (
                json!({"host": "2001:db8::1", "path_prefix": ""}),
                None,
                "[2001:db8::1]",
            ),
        ] {
            assert_eq!(
                rules_of(&with_use(name, statement, written)),
                [(port, text.to_owned())],
                "{name}"
            );
        }
    }
}

#[test]
fn every_version_refuses_a_wrong_port() {
    for (name, statement, extended) in KEY_STATEMENTS {
        let read = |port: Value| {
            let rule = json!({"host": "nas.home.example", "path_prefix": "", "port": port});
            let written = if extended {
                json!({"rules": [{"host": "api.example.com", "path_prefix": ""}, rule]})
            } else {
                rule
            };
            Statement::decode_b64url(&with_use(name, statement, written)).unwrap_err()
        };
        let problem = if extended {
            "use.rules port must be a whole number from 1 to 65535 and must be left out when it is 443"
        } else {
            "use.port must be a whole number from 1 to 65535 and must be left out when it is 443"
        };
        for port in [json!(443), json!(0)] {
            assert_eq!(read(port), StatementError::Destination(problem), "{name}");
        }
        for port in [json!(65_536), json!("8443"), Value::Null] {
            assert_eq!(read(port), StatementError::Rules(problem), "{name}");
        }
        assert_eq!(read(json!(8443.5)), StatementError::Number, "{name}");
    }
}

#[test]
fn an_origin_gets_no_port() {
    for statement in [AGENT_V1, FLOW_V1] {
        for written in [
            json!({"origin": "https://nas.home.example", "port": 8443}),
            json!({"origins": ["https://a.test", "https://b.test"], "port": 8443}),
        ] {
            assert_eq!(
                error(statement, |s| s["use"] = written),
                StatementError::Members
            );
        }
    }
}
