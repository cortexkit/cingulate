//! What an entry says about denials that no longer count.
use cingulate_decode::SignedLift;
use cingulate_grant::{
    resource_label, DenyAction, DenyComputers, DenyHolder, DenyInput, DenyPayload, DenyRowInput,
    DenySubject, Resource, ResourceKind, SubjectKind,
};
use cortexkit_fleet_records::{Computers, DenyLift, LiftedDeny};

use super::*;
use crate::history::given::{lifts, HistoryDenial};

#[test]
fn earlier_removals_and_lifts_keep_their_english_without_words() {
    let f = Scratch::new();
    let removed = json!({"v":1,"kind":"permission_removed","summary":"Revoked: Send notes",
        "choice":{"id":"this_computer","label":"Revoked","effect":"remove"},
        "answered_by":{"kind":"person"},"said":{"summary":{"c":"permission_revoked","v":{"label":"Send notes"}}}});
    let lifted = json!({"v":1,"kind":"denial_lifted","summary":"Took back: \"{agent:agent-cedar} may not use Notes.\"",
        "details":[{"label":"No longer counts","value":"{agent:agent-cedar} may not use Notes."}],
        "choice":{"id":"lift","effect":"lift"},"answered_by":{"kind":"person"},
        "said":{"summary":{"c":"allowed_again","v":{"count":1}},"details":[{"l":{"c":"no_longer_counts"},"p":[{"c":"denial","v":{
            "holder":{"c":"holder_fonso","v":{"fonso":{"id":"agent-cedar"}}}}}]}]}});
    f.db().transaction(|tx| {
        for (i, entry) in [removed, lifted].into_iter().enumerate() {
            tx.execute("INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
                rusqlite::params![format!("legacy-{i}"), i, entry.to_string()])?;
        }
        Ok(())
    }).unwrap();
    let entries = f.shown();
    assert_eq!(
        entries[0]["summary"],
        "Took back: \"agent-cedar may not use Notes.\""
    );
    assert_eq!(
        entries[0]["details"][0]["value"],
        "agent-cedar may not use Notes."
    );
    assert_eq!(entries[1]["summary"], "Revoked: Send notes");
    assert!(entries.iter().all(|entry| entry.get("words").is_none()));
}

#[test]
fn a_denial_of_every_form_is_told_by_its_facts() {
    let place = |kind, key: &str| Resource {
        kind,
        key: key.into(),
        label: resource_label(kind, key).unwrap_or_else(|| "example-org/garden".into()),
    };
    let email = || Some(place(ResourceKind::Email, "exact:anna@example.org"));
    let site = || Some(place(ResourceKind::Website, "domain:example.com"));
    let repository = || Some(place(ResourceKind::Repository, "github:example-org/garden"));
    let action = |id: &str, label: &str| {
        Some(vec![DenyAction {
            id: id.into(),
            label: label.into(),
        }])
    };
    let cedar = || DenyHolder::Agent {
        agent_id: "agent-cedar".into(),
    };
    let garden = || DenyHolder::Project {
        project_root: "/home/zoe/garden".into(),
    };
    for (holder, resource, actions) in [
        (cedar(), None, None),
        (cedar(), email(), action("send", "Send an email")),
        (DenyHolder::EveryAgent, email(), None),
        (
            DenyHolder::EveryAgent,
            site(),
            action("read", "Read a page"),
        ),
        (garden(), site(), None),
        (garden(), repository(), action("push", "Push commits")),
    ] {
        let case = format!("{holder:?} {resource:?} {actions:?}");
        let payload = DenyPayload::encode(DenyInput {
            deny_id: "ab".repeat(16),
            issuer: "plexus".into(),
            computers: DenyComputers::Fleet,
            rows: vec![DenyRowInput {
                holder,
                subject: DenySubject {
                    kind: SubjectKind::Package,
                    id: "@example/garden".into(),
                },
                resource,
                actions,
            }],
        })
        .unwrap_or_else(|refusal| panic!("{case}: {refusal:?}"));
        let lift = SignedLift {
            record: DenyLift {
                id: "cd".repeat(16),
                fleet_id: "ef".repeat(16),
                issuer: "plexus".into(),
                computers: Computers::Fleet,
                lifts: vec![LiftedDeny {
                    deny_id: "ab".repeat(16),
                    deny_digest: "12".repeat(32),
                }],
                issued_at_ms: 1000,
            },
            record_digest: "34".repeat(32),
            container: Vec::new(),
        };
        let names = [("@example/garden".to_owned(), "Garden".to_owned())].into();
        let f = Scratch::new();
        f.db()
            .transaction(|tx| {
                lifts(
                    tx,
                    &[&lift],
                    HistoryPerson::default(),
                    1001,
                    &|_| None,
                    |_, _| {
                        Some(HistoryDenial {
                            payload: &payload,
                            subject_names: &names,
                        })
                    },
                )
            })
            .unwrap();
        let entry = f.rows().remove(0).4;
        completeness::assert_complete(&entry, 0);
        assert_eq!(
            entry["said"]["details"][0]["p"][0]["c"], "denial",
            "{case}: {entry:#}"
        );
    }
}

/// An entry about two rules. The first is Cedar's about the plugin that `garden` names,
/// the second is `second`, or one that Approvals doesn't know.
fn lifted_two(second: Option<(&str, &str)>, garden: &str) -> Scratch {
    let denial = |agent: &str, plugin: &str| {
        DenyPayload::encode(DenyInput {
            deny_id: "ab".repeat(16),
            issuer: "plexus".into(),
            computers: DenyComputers::Fleet,
            rows: vec![DenyRowInput {
                holder: DenyHolder::Agent {
                    agent_id: agent.into(),
                },
                subject: DenySubject {
                    kind: SubjectKind::Package,
                    id: plugin.into(),
                },
                resource: None,
                actions: None,
            }],
        })
        .unwrap()
    };
    let known = [
        Some(denial("agent-cedar", "@example/garden")),
        second.map(|(agent, plugin)| denial(agent, plugin)),
    ];
    let digests = ["12".repeat(32), "56".repeat(32)];
    let lift = SignedLift {
        record: DenyLift {
            id: "cd".repeat(16),
            fleet_id: "ef".repeat(16),
            issuer: "plexus".into(),
            computers: Computers::Fleet,
            lifts: digests
                .iter()
                .map(|digest| LiftedDeny {
                    deny_id: "ab".repeat(16),
                    deny_digest: digest.clone(),
                })
                .collect(),
            issued_at_ms: 1000,
        },
        record_digest: "34".repeat(32),
        container: Vec::new(),
    };
    let names = [
        ("@example/garden".to_owned(), garden.to_owned()),
        ("@example/meadow".to_owned(), "Meadow".to_owned()),
    ]
    .into();
    let f = Scratch::new();
    f.db()
        .transaction(|tx| {
            lifts(
                tx,
                &[&lift],
                HistoryPerson::default(),
                1001,
                &|_| None,
                |_, digest| {
                    let at = digests.iter().position(|one| one == digest)?;
                    Some(HistoryDenial {
                        payload: known[at].as_ref()?,
                        subject_names: &names,
                    })
                },
            )
        })
        .unwrap();
    f
}

fn title_of_two(second: Option<(&str, &str)>) -> String {
    let entry = lifted_two(second, "Garden").shown().remove(0);
    let title = entry["summary"].as_str().unwrap();
    // The parts for the apps say the same.
    assert_eq!(
        entry["words"]["summary"]["of"]
            .as_array()
            .map_or(1, Vec::len),
        title.split(" · ").count(),
        "{entry:#}"
    );
    title.to_owned()
}

#[test]
fn a_title_about_several_rules_names_only_what_they_share() {
    let two = "Took back 2 \"Don't allow\" rules on all computers";
    for (second, shared) in [
        (
            Some(("agent-cedar", "@example/garden")),
            " · agent-cedar · Garden",
        ),
        (Some(("agent-birch", "@example/garden")), " · Garden"),
        (Some(("agent-cedar", "@example/meadow")), " · agent-cedar"),
        (Some(("agent-birch", "@example/meadow")), ""),
        (None, ""),
    ] {
        assert_eq!(title_of_two(second), format!("{two}{shared}"), "{second:?}");
    }
}

/// The list shows one line. The words of a title that had to be cut still say all of it,
/// and a name that is looked up later stands in both.
#[test]
fn a_cut_title_has_the_words_of_the_whole_one() {
    let garden = ["Garden"; 20].join(" ");
    let f = lifted_two(Some(("agent-cedar", "@example/garden")), &garden);
    let names = HistoryNames {
        agents: [("agent-cedar".into(), "Cedar".into())].into(),
        ..HistoryNames::default()
    };
    let show = || {
        let mut page = f.db().history(HistoryFilter::default(), None, 1).unwrap();
        page.entries.pop().unwrap().show(&names)
    };
    let entry = show();
    let title = entry["summary"].as_str().unwrap();
    let start = "Took back 2 \"Don't allow\" rules on all computers · Cedar · Garden Garden";
    assert!(title.starts_with(start) && title.ends_with('…'), "{title}");
    let parts = entry["words"]["summary"]["of"].as_array().unwrap();
    assert_eq!(
        parts[1..],
        [json!({"written":"Cedar"}), json!({"written":garden})]
    );

    // A stored title that isn't the beginning of the one made from the facts is shown as it
    // is. The names' places are known only in the title made from the facts.
    let strange = title.replace("on all computers", "everywhere");
    f.db()
        .transaction(|tx| {
            tx.execute(
                "UPDATE answer_history SET entry_json=json_set(entry_json, '$.summary', ?1)",
                [&strange],
            )?;
            Ok(())
        })
        .unwrap();
    let entry = show();
    assert_eq!(entry["summary"], strange);
    assert!(entry.get("words").is_none(), "{entry:#}");
}
