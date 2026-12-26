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
