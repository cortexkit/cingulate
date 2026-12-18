use cingulate_grant::{
    Action, Decision, Effect, GrantInput, Group, Holder, RowInput, SecretDestination, SecretKind,
    Subject, SubjectKind,
};
use serde_json::{json, Value};

const LOCAL: &str = "10000000000000000000000000000000";
const OTHER: &str = "20000000000000000000000000000000";
const PREVIOUS: &str = "13131313131313131313131313131313";
pub(super) const HEAD_ONLY_EXPIRY: i64 = 1_800_000_120_000;

fn flow(machine_id: &str, version: i64, hash: &str) -> Holder {
    Holder::Flow {
        machine_id: machine_id.into(),
        flow_id: "daily-fetch".into(),
        install_id: "install-A".into(),
        version,
        code_hash: hash.repeat(32),
    }
}

fn agent(workers: bool) -> Holder {
    Holder::Agent {
        agent_id: "agent-A".into(),
        workers: Some(workers),
    }
}

fn use_secret() -> Action {
    Action {
        id: "use".into(),
        effect: Effect::Send,
        label: "Use this secret".into(),
        definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
            .into(),
    }
}

fn secret(holder: Holder, id: &str, kind: SecretKind, r#use: Value) -> RowInput {
    let methods = (matches!(holder, Holder::Flow { .. }) && kind == SecretKind::AgentApiKey)
        .then(|| vec!["GET".into(), "POST".into()]);
    RowInput {
        holder,
        subject: Subject {
            kind: SubjectKind::Secret,
            id: id.into(),
            destination: Some(SecretDestination {
                kind,
                r#use,
                machine_id: None,
            }),
        },
        actions: vec![use_secret()],
        methods,
        groups: vec![],
        resource: None,
    }
}

fn api(holder: Holder) -> RowInput {
    secret(
        holder,
        "github-token",
        SecretKind::AgentApiKey,
        json!({"host":"api.github.com","path_prefix":"/repos","location":"authorization_bearer"}),
    )
}

fn site() -> RowInput {
    secret(
        flow(LOCAL, 7, "ab"),
        "site-password",
        SecretKind::SiteLogin,
        json!({"origin":"https://accounts.example.com"}),
    )
}

/// Where the vault lets an automation send the App Store Connect key.
fn token_destination() -> SecretDestination {
    SecretDestination {
        kind: SecretKind::AgentApiKey,
        r#use: json!({"host":"api.appstoreconnect.apple.com","path_prefix":"/v1","location":"authorization_bearer"}),
        machine_id: None,
    }
}

pub(super) fn token_row() -> RowInput {
    RowInput {
        holder: flow(LOCAL, 7, "ab"),
        subject: Subject {
            kind: SubjectKind::Credential,
            id: "credential:tokenkey:appstoreconnect".into(),
            destination: Some(token_destination()),
        },
        actions: vec![Action {
            id: "use-token".into(),
            effect: Effect::Send,
            label: "Use App Store Connect key".into(),
            definition_digest: "ab".repeat(32),
        }],
        methods: Some(vec!["GET".into()]),
        groups: vec![],
        resource: None,
    }
}

pub(super) fn input(id: u8, rows: Vec<RowInput>) -> GrantInput {
    GrantInput {
        grant_id: format!("{id:02x}").repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows,
        computers: vec![LOCAL.into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

pub(super) fn flow_api() -> GrantInput {
    input(20, vec![api(flow(LOCAL, 7, "ab"))])
}

pub(super) fn flow_site() -> GrantInput {
    input(21, vec![site()])
}

pub(super) fn agent_secret() -> GrantInput {
    input(22, vec![api(agent(false))])
}

pub(super) fn local_program() -> GrantInput {
    local_program_on(23, LOCAL)
}

fn local_program_on(id: u8, machine_id: &str) -> GrantInput {
    let mut row = secret(
        agent(false),
        "sudo-password",
        SecretKind::LocalProgram,
        json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
    );
    row.subject.destination.as_mut().unwrap().machine_id = Some(machine_id.into());
    input(id, vec![row])
}

pub(super) fn upgrade() -> GrantInput {
    GrantInput {
        replaces: vec![PREVIOUS.into()],
        ..input(24, vec![api(flow(LOCAL, 8, "cd"))])
    }
}

pub(super) fn served() -> [(&'static str, GrantInput); 8] {
    [
        ("flow-api-key", flow_api()),
        ("flow-site-login", flow_site()),
        ("agent-secret", agent_secret()),
        (
            "agent-secret-head-only",
            GrantInput {
                expires_at_ms: Some(HEAD_ONLY_EXPIRY),
                ..input(34, vec![api(agent(false))])
            },
        ),
        (
            "agent-secret-with-workers",
            input(35, vec![api(agent(true))]),
        ),
        ("local-program", local_program()),
        (
            "local-program-destination-only",
            local_program_on(33, OTHER),
        ),
        ("version-upgrade", upgrade()),
    ]
}

#[allow(dead_code)]
pub(super) fn valid() -> Vec<(&'static str, GrantInput)> {
    let another_machine = GrantInput {
        computers: vec![LOCAL.into(), OTHER.into()],
        ..input(
            25,
            vec![api(flow(LOCAL, 7, "ab")), api(flow(OTHER, 7, "ab"))],
        )
    };
    let changed_hash = input(
        26,
        vec![api(flow(LOCAL, 7, "ab")), api(flow(LOCAL, 7, "cd"))],
    );
    let multiple_hosts = input(
        27,
        vec![secret(
            agent(true),
            "multi-host-key",
            SecretKind::AgentApiKey,
            json!({"rules":[{"host":"*.example.com","path_prefix":"/v1"},{"host":"api.example.net","path_prefix":""}],"location":"header:X-Api-Key"}),
        )],
    );
    let multiple_origins = input(
        28,
        vec![secret(
            agent(false),
            "multi-site-password",
            SecretKind::SiteLogin,
            json!({"origins":["https://accounts.example.com","https://login.example.net:443"]}),
        )],
    );
    let together = input(29, vec![api(flow(LOCAL, 7, "ab")), site()]);
    let mut escaped = token_row();
    if let Holder::Flow {
        flow_id,
        install_id,
        ..
    } = &mut escaped.holder
    {
        *flow_id = "fetch:%|*".into();
        *install_id = "install:%3A".into();
    }
    served()
        .into_iter()
        .chain([
            ("same-flow-two-computers", another_machine),
            ("changed-code-hash", changed_hash),
            ("multiple-host-rules", multiple_hosts),
            ("multiple-origins", multiple_origins),
            ("flow-api-key-and-site-login", together),
            ("flow-saved-token-key", input(30, vec![token_row()])),
            ("flow-key-escaping", input(31, vec![escaped])),
            ("flow-with-groups", grouped()),
        ])
        .collect()
}

pub(super) fn grouped() -> GrantInput {
    let mut grouped = token_row();
    grouped.groups.push(Group {
        id: "token.read".into(),
        label: "List apps".into(),
        effect: Effect::Read,
        digest: "cd".repeat(32),
    });
    input(32, vec![grouped])
}
