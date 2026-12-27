//! The one line that says what a permission card is about. Lists and
//! notifications show it below the title, and the title is the same for every
//! new permission, so the line has to tell one card from another.
use std::collections::BTreeSet;

use cingulate_grant::{CardRow, GrantCard, GrantPayload, Holder, ResourceKind};

use crate::hidden_characters::REPLACEMENT;

/// A line, not a page: the card itself lists every row and destination.
const MAX_CHARS: usize = 300;

/// What the summary counts. When there's just one permission, its row has the details.
pub enum Scope<'a> {
    One,
    Many {
        count: usize,
        fonsos: usize,
        automations: usize,
        computers: Vec<&'a str>,
    },
}

/// `cards` are the rendered payloads of one card. With `alternatives` they
/// offer the same permission for different times, so the first one stands for all.
/// `hidden` says which characters of a folder's name have to be replaced.
pub fn line(
    cards: &[(GrantPayload, GrantCard)],
    alternatives: bool,
    hidden: fn(char) -> bool,
) -> String {
    line_with_scope(cards, alternatives, hidden).0
}

/// What `line` returns, and with it the counts and the computers that it names, for
/// whoever wants to say the same in another language.
pub fn line_with_scope(
    cards: &[(GrantPayload, GrantCard)],
    alternatives: bool,
    hidden: fn(char) -> bool,
) -> (String, Scope<'_>) {
    let cards = if alternatives { &cards[..1] } else { cards };
    let computers: BTreeSet<_> = cards
        .iter()
        .flat_map(|(_, card)| &card.computers)
        .map(|computer| (&computer.machine_id, &computer.name))
        .collect();
    let place = match computers.first() {
        Some((_, name)) if computers.len() == 1 => format!(", on {name}"),
        _ => format!(", on {} computers", computers.len()),
    };
    let holders: Vec<_> = cards
        .iter()
        .flat_map(|(payload, _)| payload.rows().iter().map(|row| row.holder()))
        .collect();
    let mut rows = cards.iter().flat_map(|(_, card)| &card.rows);
    let (text, scope) = match (rows.next(), rows.next()) {
        (Some(row), None) => {
            let whom = match holders[0] {
                Holder::Computer => "For the whole computer".into(),
                holder => format!("For {}", name(holder, row, hidden)),
            };
            let resource = cards.iter().flat_map(|(payload, _)| payload.rows()).next();
            let resource = resource.and_then(|row| row.resource()).map(|r| r.kind);
            let what = match &row.subject.destination_line {
                Some(line) if cards[0].0.requires_sign_in_feature() => format!(
                    "{}, to sign in to {}",
                    row.subject.name,
                    line.strip_prefix("Sent only to ").unwrap_or(line)
                ),
                _ => what(row, resource),
            };
            (format!("{what}. {whom}{place}."), Scope::One)
        }
        _ => {
            let count = holders.len();
            let (whose, fonsos, automations) = whose(&holders);
            (
                format!("{count} permissions{whose}{place}."),
                Scope::Many {
                    count,
                    fonsos,
                    automations,
                    computers: computers.into_iter().map(|(id, _)| id.as_str()).collect(),
                },
            )
        }
    };
    if text.chars().count() <= MAX_CHARS {
        return (text, scope);
    }
    (
        text.chars().take(MAX_CHARS - 1).chain(['…']).collect(),
        scope,
    )
}

fn name(holder: &Holder, row: &CardRow, hidden: fn(char) -> bool) -> String {
    match holder {
        Holder::Flow { flow_id, .. } => format!("the automation {flow_id}"),
        Holder::Agent {
            workers: Some(true),
            ..
        } => format!("{} and its workers", row.holder.name),
        // A project can have the name of a Fonso, but everyone who works in it holds the
        // permission. It's named by its folder, and a folder's name may hold a line
        // break or turn the text around. The payload takes such a path as it is.
        Holder::Project { .. } => {
            let name = row.holder.name.chars();
            let name: String = name
                .map(|c| if hidden(c) { REPLACEMENT } else { c })
                .collect();
            format!("the project {name}")
        }
        Holder::Package { .. } => format!("the package {}", row.holder.name),
        _ => row.holder.name.clone(),
    }
}

/// The subject, where it may be used, and what for. A secret is only ever
/// "used"; its destination says more than that word.
fn what(row: &CardRow, kind: Option<ResourceKind>) -> String {
    let mut text = row.subject.name.clone();
    if let Some(resource) = &row.resource {
        let word = match kind {
            Some(ResourceKind::Email) => "to",
            Some(ResourceKind::Website) => "on",
            _ => "in",
        };
        text.push_str(&format!(" {word} {}", resource.label));
    }
    if let Some(destination) = &row.subject.destination_line {
        let mut chars = destination.chars();
        let first = chars.next().map(|c| c.to_lowercase().to_string());
        text.push_str(&format!(
            ", {}{}",
            first.unwrap_or_default(),
            chars.as_str()
        ));
        return text;
    }
    // "Read" says enough. "Change" and "send" don't say what, so a card that
    // adds only one or two such rights names them.
    let named: Vec<_> = row.changes.iter().chain(&row.sends).cloned().collect();
    if row.reads.is_empty() && (1..=2).contains(&named.len()) {
        text.push_str(&format!(": {}", named.join(", ")));
        return text;
    }
    let can: Vec<_> = [
        ("read", &row.reads),
        ("change", &row.changes),
        ("send", &row.sends),
    ]
    .into_iter()
    .filter(|(_, labels)| !labels.is_empty())
    .map(|(word, _)| word)
    .collect();
    match can.split_last() {
        Some((last, [])) => text.push_str(&format!(": {last}")),
        Some((last, rest)) => text.push_str(&format!(": {} and {last}", rest.join(", "))),
        None => {}
    }
    text
}

/// Counts the holders by kind. Nothing is said for a kind that has no plain
/// word here; the rows on the card name each holder anyway.
fn whose(holders: &[&Holder]) -> (String, usize, usize) {
    let mut agents = BTreeSet::new();
    let mut flows = BTreeSet::new();
    for holder in holders {
        match holder {
            Holder::Agent { agent_id, .. } => {
                agents.insert(agent_id);
            }
            Holder::Flow {
                flow_id,
                machine_id,
                ..
            } => {
                flows.insert((machine_id, flow_id));
            }
            _ => return (String::new(), 0, 0),
        }
    }
    let count = |count: usize, one: &str, many: &str| match count {
        0 => None,
        1 => Some(format!("1 {one}")),
        count => Some(format!("{count} {many}")),
    };
    let parts: Vec<_> = [
        count(agents.len(), "Fonso", "Fonsos"),
        count(flows.len(), "automation", "automations"),
    ]
    .into_iter()
    .flatten()
    .collect();
    (
        format!(" for {}", parts.join(" and ")),
        agents.len(),
        flows.len(),
    )
}

#[cfg(test)]
mod tests {
    use cingulate_grant::{render, GrantInput, Name, Names, RecordFacts, RowInput};
    use serde_json::Value;

    use super::*;
    use crate::hidden_characters::is_strict_name_hidden;

    const GROUPS: &str = include_str!("../../../test-vectors/grant-payload-v2.1/valid.json");
    const PLACES: &str = include_str!("../../../test-vectors/grant-places-v1/valid.json");
    const SECRETS: &str = include_str!("../../../test-vectors/grant-secrets-v1/valid.json");

    fn card(set: &str, case: &str) -> (GrantPayload, GrantCard) {
        let set: Value = serde_json::from_str(set).unwrap();
        let case = set["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|value| value["case"] == case)
            .unwrap();
        let record = &case["record"];
        let computers: Vec<String> = serde_json::from_value(record["computers"].clone()).unwrap();
        let payload = GrantPayload::decode(
            case["payload_utf8"].as_str().unwrap().as_bytes(),
            RecordFacts {
                id: record["id"].as_str().unwrap(),
                computers: &computers,
                payload_digest: record["payload_digest"].as_str().unwrap(),
                issued_at_ms: record["issued_at_ms"].as_i64().unwrap(),
            },
        )
        .unwrap();
        let mut names = Names::default();
        let name = |name: &str| Name {
            name: name.into(),
            source: "sample".into(),
        };
        for id in ["agent-A", "agent-cedar", "agent-example"] {
            names.agents.insert(id.into(), name("Cedar"));
        }
        names
            .subjects
            .insert("github_app:20418".into(), name("cedar-bot"));
        names
            .computers
            .insert("10000000000000000000000000000000".into(), name("Studio"));
        let card = render(&payload, &names);
        (payload, card)
    }

    #[test]
    fn one_permission_names_its_subject_place_use_and_holder() {
        for (set, case, expected) in [
            (GROUPS, "use-group-only", "cedar-bot in example-org/repo-00: read, change and send. For Cedar, on Studio."),
            (SECRETS, "agent-secret-head-only", "Secret github-token, sent only to api.github.com/repos. For Cedar, on Studio."),
            (SECRETS, "agent-secret-with-workers", "Secret github-token, sent only to api.github.com/repos. For Cedar and its workers, on Studio."),
            (SECRETS, "local-program", "Secret sudo-password, used by sudo on Studio. For Cedar, on Studio."),
            (SECRETS, "flow-api-key", "Secret github-token, sent only to api.github.com/repos. For the automation daily-fetch, on Studio."),
        ] {
            assert_eq!(
                line(&[card(set, case)], false, is_strict_name_hidden),
                expected,
                "{case}"
            );
        }
    }

    #[test]
    fn one_or_two_added_rights_are_named() {
        let line_for = |reads: &[&str], changes: &[&str], sends: &[&str]| {
            let mut sample = card(GROUPS, "use-group-only");
            let row = &mut sample.1.rows[0];
            let labels = |labels: &[&str]| labels.iter().map(|label| label.to_string()).collect();
            row.reads = labels(reads);
            row.changes = labels(changes);
            row.sends = labels(sends);
            line(&[sample], false, is_strict_name_hidden)
        };
        for (reads, changes, sends, expected) in [
            (
                &[][..],
                &[][..],
                &["Repeat test runs", "Start test runs"][..],
                "Repeat test runs, Start test runs",
            ),
            (
                &[],
                &["Edit pages"],
                &["Send pages"],
                "Edit pages, Send pages",
            ),
            (
                &[],
                &[],
                &["Send pages", "Send notes", "Send files"],
                "send",
            ),
            (&["Read pages"], &[], &["Send pages"], "read and send"),
            (&["Read pages"], &[], &[], "read"),
        ] {
            assert_eq!(
                line_for(reads, changes, sends),
                format!("cedar-bot in example-org/repo-00: {expected}. For Cedar, on Studio.")
            );
        }
    }

    #[test]
    fn an_email_and_a_website_read_like_places() {
        for (case, expected) in [
            (
                "email-keys",
                "mail-1 to anyone: Send email. For Cedar, on Studio.",
            ),
            (
                "website-keys",
                "Browser on example.com and everything below it: Browse. For Cedar, on Studio.",
            ),
        ] {
            let (payload, mut card) = card(PLACES, case);
            card.rows.truncate(1);
            assert_eq!(
                line(&[(payload, card)], false, is_strict_name_hidden),
                expected
            );
        }
    }

    #[test]
    fn several_permissions_are_counted_with_their_holders_and_computers() {
        for (cards, expected) in [
            (
                vec![card(GROUPS, "keep-existing-37-rows")],
                "37 permissions for 1 Fonso, on 2 computers.",
            ),
            (
                vec![card(SECRETS, "flow-api-key-and-site-login")],
                "2 permissions for 1 automation, on Studio.",
            ),
            (
                vec![
                    card(SECRETS, "agent-secret"),
                    card(SECRETS, "flow-api-key"),
                    card(SECRETS, "local-program"),
                ],
                "3 permissions for 1 Fonso and 1 automation, on Studio.",
            ),
        ] {
            assert_eq!(line(&cards, false, is_strict_name_hidden), expected);
        }
    }

    #[test]
    fn a_choice_of_durations_is_still_one_permission() {
        let cards = [
            card(SECRETS, "agent-secret-head-only"),
            card(SECRETS, "agent-secret-with-workers"),
        ];
        assert_eq!(
            line(&cards, true, is_strict_name_hidden),
            "Secret github-token, sent only to api.github.com/repos. For Cedar, on Studio."
        );
    }

    #[test]
    fn a_project_folder_shows_characters_that_would_disguise_it() {
        let (payload, _) = card(GROUPS, "use-group-only");
        let row = &payload.rows()[0];
        let input = GrantInput {
            grant_id: payload.grant_id().into(),
            issuer: payload.issuer().into(),
            decision: payload.decision(),
            rows: vec![RowInput {
                holder: Holder::Project {
                    project_root: "/work/a\u{202e}b\u{2028}c\nd".into(),
                },
                subject: row.subject().clone(),
                resource: row.resource().cloned(),
                actions: row.actions().to_vec(),
                groups: row.groups().to_vec(),
                methods: None,
            }],
            computers: payload.computers().to_vec(),
            expires_at_ms: None,
            replaces: vec![],
        };
        let payload = GrantPayload::encode(input, 0).unwrap();
        let card = render(&payload, &Names::default());
        // The rows keep the signed path; only this line is our own text.
        assert_eq!(card.rows[0].holder.name, "/work/a\u{202e}b\u{2028}c\nd");
        let line = line(&[(payload, card)], false, is_strict_name_hidden);
        assert!(
            line.contains("For the project /work/a\u{fffd}b\u{fffd}c\u{fffd}d, on "),
            "{line}"
        );
    }

    #[test]
    fn a_long_line_is_cut_and_says_so() {
        let mut long = card(GROUPS, "use-group-only");
        long.1.rows[0].resource.as_mut().unwrap().label = "ö".repeat(400);
        let text = line(&[long], false, is_strict_name_hidden);
        assert_eq!(text.chars().count(), MAX_CHARS);
        assert!(text.ends_with('…'));
    }
}
