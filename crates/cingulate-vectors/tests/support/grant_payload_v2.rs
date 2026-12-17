use cingulate_grant::{
    Action, Decision, Effect, GrantInput, Group, Holder, Resource, ResourceKind, RowInput, Subject,
    SubjectKind,
};

pub const NOW: u64 = 1_800_000_000_000;
pub const ISSUED: u64 = NOW - 1_000;
pub const LOCAL: &str = "10000000000000000000000000000000";
pub const PAIRED: &str = "20000000000000000000000000000000";

// The vault's real GitHub action-group digests, from claustrum tag
// `github-vocabulary-v1.2` (commit 8fd89251b15bddfce51f230b4a972afe8988b967),
// file `test-vectors/github-vocabulary-v1.2/github-vocabulary.json` (sha256
// d7a8c441310bc43c378b39b5ac2cd5a402ba626e1fff92b4084ada41adf80064).
pub const VAULT_GROUP_CHANGE_DIGEST: &str =
    "1b0fb441d397b9b93df118bc08be44421dae314d894d05b3c94d1d62e237dd52";
pub const VAULT_GROUP_READ_DIGEST: &str =
    "cf9159fb022a32fba92ac9d65e58adf4bbb9ad3aa08f67dc0d3bf0488ef50fd2";
pub const VAULT_GROUP_SEND_DIGEST: &str =
    "aedca84995c6cc938d6b16b6bc73736219ed8662e0cdf860a9fb2ec3a08cdb21";
pub const VAULT_ACTION_ID: &str = "github.commit.check_runs";
pub const VAULT_ACTION_DIGEST: &str =
    "ce310c7ef5212a8c72f74b8edde56e98794550b21ea99d4ee640669757539a07";
pub const VAULT_ACTION_LABEL: &str = "List checks on a commit";
#[allow(dead_code)]
pub const VAULT_VOCABULARY_SHA256: &str =
    "d7a8c441310bc43c378b39b5ac2cd5a402ba626e1fff92b4084ada41adf80064";

fn github_row_with_digests(
    read_digest: String,
    change_digest: String,
    send_digest: String,
    bot: usize,
    repo: usize,
) -> RowInput {
    let path = format!("example-org/repo-{repo:02}");
    RowInput {
        holder: Holder::Agent {
            agent_id: "agent-example".into(),
            workers: None,
        },
        subject: Subject {
            kind: SubjectKind::Bot,
            destination: None,
            id: format!("github_app:{}", 20_418 + bot),
        },
        resource: Some(Resource {
            kind: ResourceKind::Repository,
            key: format!("github:{path}"),
            label: path,
        }),
        actions: vec![],
        methods: None,
        groups: [
            ("read", "Read", Effect::Read, read_digest),
            ("change", "Change", Effect::Change, change_digest),
            ("send", "Send", Effect::Send, send_digest),
        ]
        .into_iter()
        .map(|(suffix, label, effect, digest)| Group {
            id: format!("github.group.{suffix}"),
            digest,
            label: label.into(),
            effect,
        })
        .collect(),
    }
}

fn github_row(bot: usize, repo: usize) -> RowInput {
    github_row_with_digests("11".repeat(32), "22".repeat(32), "33".repeat(32), bot, repo)
}

pub fn github_row_vault(bot: usize, repo: usize) -> RowInput {
    github_row_with_digests(
        VAULT_GROUP_READ_DIGEST.into(),
        VAULT_GROUP_CHANGE_DIGEST.into(),
        VAULT_GROUP_SEND_DIGEST.into(),
        bot,
        repo,
    )
}

fn action_placeholder() -> Action {
    Action {
        id: "github.checks.read".into(),
        definition_digest: "34".repeat(32),
        label: "Read check runs".into(),
        effect: Effect::Read,
    }
}

fn action_vault() -> Action {
    Action {
        id: VAULT_ACTION_ID.into(),
        definition_digest: VAULT_ACTION_DIGEST.into(),
        label: VAULT_ACTION_LABEL.into(),
        effect: Effect::Read,
    }
}

pub fn use_groups() -> GrantInput {
    use_groups_for(false)
}

pub fn use_groups_vault() -> GrantInput {
    use_groups_for(true)
}

fn use_groups_for(vault: bool) -> GrantInput {
    let row = if vault {
        github_row_vault(0, 0)
    } else {
        github_row(0, 0)
    };
    GrantInput {
        grant_id: "a1".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![row],
        computers: vec![LOCAL.into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

pub fn keep_existing() -> GrantInput {
    keep_existing_for(false)
}

pub fn keep_existing_vault() -> GrantInput {
    keep_existing_for(true)
}

fn keep_existing_for(vault: bool) -> GrantInput {
    let rows = if vault {
        (0..37)
            .rev()
            .map(|n| github_row_vault(n / 6, n % 6))
            .collect()
    } else {
        (0..37).rev().map(|n| github_row(n / 6, n % 6)).collect()
    };
    GrantInput {
        grant_id: "a2".repeat(16),
        decision: Decision::KeepExisting,
        rows,
        computers: vec![PAIRED.into(), LOCAL.into()],
        ..use_groups_for(vault)
    }
}

pub fn mixed() -> GrantInput {
    mixed_for(false)
}

pub fn mixed_vault() -> GrantInput {
    mixed_for(true)
}

fn mixed_for(vault: bool) -> GrantInput {
    let action = if vault {
        action_vault()
    } else {
        action_placeholder()
    };
    let mut row = if vault {
        github_row_vault(0, 0)
    } else {
        github_row(0, 0)
    };
    row.actions.push(action.clone());
    let mut actions_only = if vault {
        github_row_vault(0, 1)
    } else {
        github_row(0, 1)
    };
    actions_only.actions.clone_from(&row.actions);
    actions_only.groups.clear();
    GrantInput {
        grant_id: "a3".repeat(16),
        issuer: "plexus".into(),
        rows: vec![row, actions_only],
        computers: vec![LOCAL.into(), PAIRED.into()],
        ..use_groups_for(vault)
    }
}

// Checks the vault constants against a staged copy of the vocabulary file,
// when that copy is present. The copy lives under the git-ignored
// `.cortexkit/internal-docs/contract-ref/` directory and is never vendored.
#[test]
fn vault_group_and_action_digests_match_staged_vocabulary_when_present() {
    use sha2::Digest as _;
    let manifest = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(
        "../../.cortexkit/internal-docs/contract-ref/github-vocabulary-v1.2/github-vocabulary.json",
    );
    if !manifest.exists() {
        return;
    }
    let bytes = std::fs::read(&manifest).unwrap();
    assert_eq!(
        format!("{:x}", sha2::Sha256::digest(&bytes)),
        VAULT_VOCABULARY_SHA256,
        "staged vocabulary sha256"
    );
    let vocabulary: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let mut groups = std::collections::BTreeMap::new();
    for group in vocabulary["groups"].as_array().unwrap() {
        groups.insert(
            group["id"].as_str().unwrap().to_owned(),
            (
                group["digest"].as_str().unwrap().to_owned(),
                group["label"].as_str().unwrap().to_owned(),
                group["effect"].as_str().unwrap().to_owned(),
            ),
        );
    }
    assert_eq!(
        groups["github.group.change"],
        (
            VAULT_GROUP_CHANGE_DIGEST.to_owned(),
            "Change".to_owned(),
            "change".to_owned()
        )
    );
    assert_eq!(
        groups["github.group.read"],
        (
            VAULT_GROUP_READ_DIGEST.to_owned(),
            "Read".to_owned(),
            "read".to_owned()
        )
    );
    assert_eq!(
        groups["github.group.send"],
        (
            VAULT_GROUP_SEND_DIGEST.to_owned(),
            "Send".to_owned(),
            "send".to_owned()
        )
    );
    let action = vocabulary["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == VAULT_ACTION_ID)
        .unwrap_or_else(|| panic!("staged vocabulary misses {VAULT_ACTION_ID}"));
    assert_eq!(action["definition_digest"], VAULT_ACTION_DIGEST);
    assert_eq!(action["label"], VAULT_ACTION_LABEL);
    assert_eq!(action["effect"], "read");
}
