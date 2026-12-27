//! Removing a standing denial ("Don't allow") can widen access: the holder
//! then asks again, or a broader allow the denial was overriding applies. So
//! such a removal needs the device check on the device in hand, not the
//! silent confirmation an ordinary revoke gets. A row whose effect Approvals
//! doesn't know, an id absent from a readable listing, or a listing it couldn't
//! read gets the same check, because the target may be a denial.
use serde_json::Value;
use subc_protocol::manifest::is_display_safe_char;

use crate::operator_summary::{shorten, MAX as SUMMARY_MAX};

/// The operation named in the device check's `operator.confirm`. It is
/// deliberately absent from the manifest's `confirm_operations`, so the daemon
/// never confirms it silently from a trusted route.
pub(super) const OPERATION: &str = "permissions.unblock";
/// Tells holders that Approvals marks a revoke event with `check: "device"`
/// after the person passed the device check.
pub(super) const CAPABILITY: &str = "deny-revoke-check/v1";
/// Below this many characters a shortened row label no longer tells the person
/// which rule they are removing, so a batch summary counts the rows instead.
const LABEL_MIN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reason {
    Deny,
    UnknownEffect,
    Unreadable,
    NotListed,
}

/// A revoke target that needs the device check, with what the person is told
/// about it.
#[derive(Debug, Clone)]
pub(super) struct NeedsCheck {
    reason: Reason,
    label: Option<String>,
    module: String,
}

/// What the holder's pre-confirmation read established about the target row.
pub(super) enum TargetRow<'a> {
    /// The listing was read. `None` means that it does not contain the id.
    Listed(Option<&'a Value>),
    /// The listing itself could not be read.
    Unreadable,
}

/// Decide whether revoking the target needs the device check. A listed row
/// without `effect` is an allow and needs no device check; a denial, an unknown
/// effect, an id missing from a readable listing and an unreadable listing all
/// need it.
pub(super) fn classify(row: TargetRow<'_>, module_name: &str) -> Option<NeedsCheck> {
    let module = clean(module_name).unwrap_or_else(|| "this module".into());
    let row = match row {
        TargetRow::Unreadable => {
            return Some(NeedsCheck {
                reason: Reason::Unreadable,
                label: None,
                module,
            });
        }
        TargetRow::Listed(None) => {
            return Some(NeedsCheck {
                reason: Reason::NotListed,
                label: None,
                module,
            });
        }
        TargetRow::Listed(Some(row)) => row,
    };
    let effect = row.get("effect")?;
    Some(NeedsCheck {
        reason: if effect == "deny" {
            Reason::Deny
        } else {
            Reason::UnknownEffect
        },
        label: row_label(row),
        module,
    })
}

/// The row as the Permissions page shows it: the provider's sentence, then
/// who holds it.
fn row_label(row: &Value) -> Option<String> {
    let text = |value: &Value| value.as_str().and_then(clean);
    let sentence = text(&row["scope_label"]).or_else(|| text(&row["subject_label"]))?;
    let holder = &row["holder"];
    // An installed module's label is only its own claim, so the check also names
    // its module_id; otherwise a label alone could pass it off as another program.
    let holder_name = if holder.get("kind").and_then(Value::as_str) == Some("installed_module") {
        cingulate_store::RemovedPermission::installed_module_name(
            text(&holder["module_id"]),
            text(&holder["label"]),
        )
    } else {
        text(&holder["label"])
    };
    Some(match holder_name {
        Some(holder) => format!("\"{sentence}\" for {holder}"),
        None => format!("\"{sentence}\""),
    })
}

fn item(target: &NeedsCheck, label: Option<&str>) -> String {
    let module = &target.module;
    match (target.reason, label) {
        (Reason::Deny, Some(label)) => format!("the \"Don't allow\" rule {label} in {module}"),
        (Reason::Deny, None) => format!("a \"Don't allow\" rule in {module}"),
        (Reason::UnknownEffect, Some(label)) => format!("the rule {label} in {module}"),
        (Reason::UnknownEffect, None) => format!("a rule in {module}"),
        (Reason::Unreadable, _) => format!("a permission Approvals couldn't read in {module}"),
        (Reason::NotListed, _) => format!("a permission that {module} no longer lists"),
    }
}

/// What was removed, for the history of answers. `check` is what `classify` said
/// about the row.
pub(super) fn removed(
    row: Option<&Value>,
    check: Option<&NeedsCheck>,
    module_name: &str,
) -> String {
    let sentence = row.and_then(|row| {
        let text = |member: &str| row[member].as_str().and_then(clean);
        text("scope_label").or_else(|| text("subject_label"))
    });
    let what = match (check, sentence) {
        (None, Some(sentence)) => sentence,
        (None, None) => format!("a permission in {}", clean(module_name).unwrap_or_default()),
        (Some(check), Some(sentence)) if check.reason == Reason::Deny => {
            return format!("Removed a \"Don't allow\": {sentence}");
        }
        (Some(check), _) => item(check, check.label.as_deref()),
    };
    format!("Revoked: {what}")
}

/// The summary for removing one row.
pub(super) fn single_summary(target: &NeedsCheck) -> String {
    let verb = match target.reason {
        Reason::Deny | Reason::UnknownEffect => "Remove",
        Reason::Unreadable | Reason::NotListed => "Revoke",
    };
    let render = |label: Option<&str>| format!("{verb} {}", item(target, label));
    let Some(label) = target.label.as_deref() else {
        return fit(render(None));
    };
    let full = render(Some(label));
    let over = chars(&full).saturating_sub(SUMMARY_MAX);
    if over == 0 {
        return full;
    }
    let keep = chars(label).saturating_sub(over).max(1);
    fit(render(Some(&shorten(label, keep))))
}

/// The summary for a `targets` batch in which `checked` need the device check.
/// It names each of those rows, shortening their labels evenly to fit; when
/// even short labels don't fit, it counts the rows and names their modules.
pub(super) fn batch_summary(count: usize, scope: &str, checked: &[NeedsCheck]) -> String {
    let noun = if count == 1 {
        "permission"
    } else {
        "permissions"
    };
    let lead = format!("Revoke {count} {noun} on {scope}, including ");
    let render = |limit: Option<usize>| {
        let items: Vec<_> = checked
            .iter()
            .map(|target| {
                let label = target.label.as_deref().map(|label| match limit {
                    Some(limit) => shorten(label, limit),
                    None => label.to_owned(),
                });
                item(target, label.as_deref())
            })
            .collect();
        format!("{lead}{}", items.join("; "))
    };
    let full = render(None);
    if chars(&full) <= SUMMARY_MAX {
        return full;
    }
    let longest = checked
        .iter()
        .filter_map(|target| target.label.as_deref().map(chars))
        .max()
        .unwrap_or(0);
    // Give every label the same allowance, the largest that fits.
    if let Some(summary) = (LABEL_MIN..longest)
        .rev()
        .map(|limit| render(Some(limit)))
        .find(|summary| chars(summary) <= SUMMARY_MAX)
    {
        return summary;
    }
    let rows = checked.len();
    let kind = match (
        checked.iter().all(|target| target.reason == Reason::Deny),
        rows,
    ) {
        (true, 1) => "\"Don't allow\" rule",
        (true, _) => "\"Don't allow\" rules",
        (false, 1) => "permission that needs \"Verify it's you\"",
        (false, _) => "permissions that need \"Verify it's you\"",
    };
    let mut modules: Vec<&str> = Vec::new();
    for target in checked {
        if !modules.contains(&target.module.as_str()) {
            modules.push(&target.module);
        }
    }
    fit(format!("{lead}{rows} {kind} in {}", modules.join(" and ")))
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

fn fit(summary: String) -> String {
    shorten(&summary, SUMMARY_MAX)
}

/// Provider and module text may hold characters the daemon refuses in a
/// summary (control, format and separator characters) or that could disguise
/// it. Each run of them, and of whitespace, becomes one space.
fn clean(text: &str) -> Option<String> {
    let words: Vec<_> = text
        .split(|ch: char| ch.is_whitespace() || hidden(ch))
        .filter(|word| !word.is_empty())
        .collect();
    (!words.is_empty()).then(|| words.join(" "))
}

pub(super) fn hidden(ch: char) -> bool {
    !is_display_safe_char(ch) || matches!(ch, '\u{00AD}' | '\u{E0000}'..='\u{E007F}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn find<'a>(rows: &'a [Value], id: &str) -> Option<&'a Value> {
        rows.iter().find(|row| row["id"] == id)
    }

    fn classify_in(rows: &[Value], id: &str, module: &str) -> Option<NeedsCheck> {
        classify(TargetRow::Listed(find(rows, id)), module)
    }

    fn deny(id: &str, scope_label: &str) -> Value {
        json!({"id":id,"effect":"deny","scope_label":scope_label,
            "holder":{"kind":"federated","label":"Juniper · Sage"}})
    }

    #[test]
    fn only_rows_without_effect_skip_the_device_check() {
        let rows = [
            json!({"id":"allow","scope_label":"read your mail"}),
            deny("deny", "never read your mail"),
            json!({"id":"future","effect":"quarantine","scope_label":"hold your mail"}),
            json!({"id":"null","effect":null}),
        ];
        assert!(classify_in(&rows, "allow", "Service Connections").is_none());
        for id in ["deny", "future", "null", "missing"] {
            assert!(
                classify_in(&rows, id, "Service Connections").is_some(),
                "{id}"
            );
        }
        assert!(classify(TargetRow::Unreadable, "Service Connections").is_some());
    }

    #[test]
    fn single_summaries_name_the_row_and_module() {
        let rows = [
            deny("deny", "never read your mail"),
            json!({"id":"future","effect":"quarantine","subject_label":"Mail"}),
            json!({"id":"bare","effect":"deny"}),
        ];
        let summary = |id| single_summary(&classify_in(&rows, id, "Service Connections").unwrap());
        assert_eq!(
            summary("deny"),
            "Remove the \"Don't allow\" rule \"never read your mail\" for Juniper · Sage in Service Connections"
        );
        assert_eq!(
            summary("future"),
            "Remove the rule \"Mail\" in Service Connections"
        );
        assert_eq!(
            summary("bare"),
            "Remove a \"Don't allow\" rule in Service Connections"
        );
        assert_eq!(
            summary("missing"),
            "Revoke a permission that Service Connections no longer lists"
        );
        assert_eq!(
            single_summary(&classify(TargetRow::Unreadable, "Service Connections").unwrap()),
            "Revoke a permission Approvals couldn't read in Service Connections"
        );
    }

    #[test]
    fn installed_module_removal_names_module_id_beside_its_label_claim() {
        let rows = [
            json!({"id":"named","effect":"deny","scope_label":"Key Guard may not work in your chats",
                "holder":{"kind":"installed_module","module_id":"key-guard","label":"Key Guard"}}),
            json!({"id":"unnamed","effect":"deny","scope_label":"Key Guard may not work in your chats",
                "holder":{"kind":"installed_module","module_id":"key-guard"}}),
            json!({"id":"same","effect":"deny","scope_label":"Key Guard may not work in your chats",
                "holder":{"kind":"installed_module","module_id":"key-guard","label":"key-guard"}}),
            json!({"id":"cortexkit","effect":"deny","scope_label":"may not run",
                "holder":{"kind":"module","module_id":"broca","label":"Model Runner"}}),
        ];
        let summary = |id| single_summary(&classify_in(&rows, id, "Agent Coordination").unwrap());
        assert_eq!(
            summary("named"),
            "Remove the \"Don't allow\" rule \"Key Guard may not work in your chats\" for Key Guard (key-guard) in Agent Coordination"
        );
        assert_eq!(
            summary("unnamed"),
            "Remove the \"Don't allow\" rule \"Key Guard may not work in your chats\" for key-guard in Agent Coordination"
        );
        assert_eq!(summary("same"), summary("unnamed"));
        // CortexKit's own module holder keeps the label-only wording.
        assert_eq!(
            summary("cortexkit"),
            "Remove the \"Don't allow\" rule \"may not run\" for Model Runner in Agent Coordination"
        );
    }

    #[test]
    fn hidden_characters_never_reach_the_summary() {
        let rows = [json!({"id":"deny","effect":"deny",
            "scope_label":" never\u{202e} read\nyour\u{200b}mail\t",
            "holder":{"label":"\u{feff}"}})];
        assert_eq!(
            single_summary(&classify_in(&rows, "deny", "Service\u{2028}Connections").unwrap()),
            "Remove the \"Don't allow\" rule \"never read your mail\" in Service Connections"
        );
    }

    #[test]
    fn single_summary_is_kept_at_200_and_shortened_past_it() {
        let fixed = chars("Remove the \"Don't allow\" rule \"\" in M");
        let exact = "a".repeat(SUMMARY_MAX - fixed);
        let rows = [
            json!({"id":"exact","effect":"deny","scope_label":exact}),
            json!({"id":"over","effect":"deny","scope_label":format!("{exact}é")}),
        ];
        let at = single_summary(&classify_in(&rows, "exact", "M").unwrap());
        assert_eq!(chars(&at), SUMMARY_MAX);
        assert!(at.contains(&exact));
        let past = single_summary(&classify_in(&rows, "over", "M").unwrap());
        assert_eq!(chars(&past), SUMMARY_MAX);
        assert!(past.contains('…'), "{past}");
        assert!(past.ends_with("… in M"), "{past}");
    }

    #[test]
    fn no_longer_listed_text_also_fits_a_targets_summary() {
        let missing = classify_in(&[], "gone", "Service Connections").unwrap();
        assert_eq!(
            batch_summary(1, "this computer", &[missing]),
            "Revoke 1 permission on this computer, including a permission that Service Connections no longer lists"
        );
        let missing = classify_in(&[], "gone", &"m".repeat(180)).unwrap();
        let summary = single_summary(&missing);
        assert_eq!(chars(&summary), SUMMARY_MAX, "{summary}");
        assert!(summary.ends_with('…'), "{summary}");
    }

    #[test]
    fn batch_summary_shortens_labels_evenly_then_counts_rows() {
        let checked = |labels: &[String]| -> Vec<NeedsCheck> {
            let rows: Vec<_> = labels
                .iter()
                .enumerate()
                .map(|(i, label)| deny(&i.to_string(), label))
                .collect();
            (0..labels.len())
                .map(|i| classify_in(&rows, &i.to_string(), "Service Connections").unwrap())
                .collect()
        };
        let short = checked(&["never send to example.test".into()]);
        assert_eq!(
            batch_summary(2, "this computer", &short),
            "Revoke 2 permissions on this computer, including the \"Don't allow\" rule \"never send to example.test\" for Juniper · Sage in Service Connections"
        );

        let two = checked(&["x".repeat(90), "y".repeat(90)]);
        let shortened = batch_summary(3, "all computers", &two);
        assert!(chars(&shortened) <= SUMMARY_MAX, "{shortened}");
        assert_eq!(shortened.matches('…').count(), 2, "{shortened}");
        assert!(shortened.contains("xxxxxxxxx") && shortened.contains("yyyyyyyyy"));

        let many = checked(&vec!["z".repeat(40); 4]);
        assert_eq!(
            batch_summary(5, "all computers", &many),
            "Revoke 5 permissions on all computers, including 4 \"Don't allow\" rules in Service Connections"
        );

        // When the rows aren't all denials, the counted summary names the step
        // as the person knows it, because the OS prompt shows this text.
        let rows: Vec<_> = (0..4)
            .map(|i| json!({"id":i.to_string(),"effect":"quarantine","scope_label":"z".repeat(40)}))
            .collect();
        let unknown: Vec<_> = (0..4)
            .map(|i| classify_in(&rows, &i.to_string(), "Service Connections").unwrap())
            .collect();
        assert_eq!(
            batch_summary(5, "all computers", &unknown),
            "Revoke 5 permissions on all computers, including 4 permissions that need \"Verify it's you\" in Service Connections"
        );

        let mut mixed = checked(&["z".repeat(40)]);
        mixed.extend(unknown[..3].iter().cloned());
        let summary = batch_summary(4, "all computers", &mixed);
        assert_eq!(
            summary,
            "Revoke 4 permissions on all computers, including 4 permissions that need \"Verify it's you\" in Service Connections"
        );

        // A very long module name pushes even one shortened row past the limit;
        // the counted summary is then cut to 200 characters.
        let single = [classify_in(&rows, "0", &"m".repeat(140)).unwrap()];
        let counted = batch_summary(2, "this computer", &single);
        assert!(
            counted.starts_with("Revoke 2 permissions on this computer, including 1 permission that needs \"Verify it's you\" in m"),
            "{counted}"
        );
        assert_eq!(chars(&counted), SUMMARY_MAX, "{counted}");
    }
}
