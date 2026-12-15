use cingulate_grant::{
    Action, Decision, Effect, GrantInput, Group, Holder, Resource, ResourceKind, RowInput, Subject,
    SubjectKind,
};

pub const NOW: u64 = 1_800_000_000_000;
pub const ISSUED: u64 = NOW - 1_000;
pub const LOCAL: &str = "10000000000000000000000000000000";
pub const PAIRED: &str = "20000000000000000000000000000000";

fn github_row(bot: usize, repo: usize) -> RowInput {
    let path = format!("example-org/repo-{repo:02}");
    RowInput {
        holder: Holder::Agent {
            agent_id: "agent-example".into(),
        },
        subject: Subject {
            kind: SubjectKind::Bot,
            id: format!("github_app:{}", 20_418 + bot),
        },
        resource: Some(Resource {
            kind: ResourceKind::Repository,
            key: format!("github:{path}"),
            label: path,
        }),
        actions: vec![],
        groups: [
            ("read", "Read", Effect::Read, "11"),
            ("change", "Change", Effect::Change, "22"),
            ("send", "Send", Effect::Send, "33"),
        ]
        .into_iter()
        .map(|(suffix, label, effect, digest)| Group {
            id: format!("github.group.{suffix}"),
            digest: digest.repeat(32),
            label: label.into(),
            effect,
        })
        .collect(),
    }
}

pub fn use_groups() -> GrantInput {
    GrantInput {
        grant_id: "a1".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![github_row(0, 0)],
        computers: vec![LOCAL.into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

pub fn keep_existing() -> GrantInput {
    GrantInput {
        grant_id: "a2".repeat(16),
        decision: Decision::KeepExisting,
        rows: (0..37).rev().map(|n| github_row(n / 6, n % 6)).collect(),
        computers: vec![PAIRED.into(), LOCAL.into()],
        ..use_groups()
    }
}

pub fn mixed() -> GrantInput {
    let mut row = github_row(0, 0);
    row.actions.push(Action {
        id: "github.checks.read".into(),
        definition_digest: "34".repeat(32),
        label: "Read check runs".into(),
        effect: Effect::Read,
    });
    let mut actions_only = github_row(0, 1);
    actions_only.actions.clone_from(&row.actions);
    actions_only.groups.clear();
    GrantInput {
        grant_id: "a3".repeat(16),
        issuer: "plexus".into(),
        rows: vec![row, actions_only],
        computers: vec![LOCAL.into(), PAIRED.into()],
        ..use_groups()
    }
}
