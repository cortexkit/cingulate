use serde_json::Value;

/// Check the English and the stored phrases independently, including which side
/// of each line is ours. A phrase on just one side can't cover the other side.
pub fn assert_complete(entry: &Value, capability_rows: usize) {
    let said = &entry["said"];
    if entry["shortened"] == true {
        assert!(entry.get("said").is_none());
        return;
    }
    let kind = entry["kind"].as_str().unwrap();
    let summary = &entry["summary"];
    let action = entry["facts"][0]["value"].as_str().unwrap_or_default();
    let known_action = matches!(action, "Reads files" | "Changes files" | "Runs a command");
    let summary_is_ours = summary != &entry["title"]
        // A generic saved-secret summary is only a fallback for an unrecognized statement.
        && !(kind == "secret_use" && summary == "Use a saved secret")
        // Requests retained from a version that knew another operation show its token.
        && !(kind == "tool_permission" && !known_action);
    assert_eq!(
        said["summary"]["c"].is_string(),
        summary_is_ours,
        "{entry:#}"
    );

    for list in ["details", "refused", "facts"] {
        let rows = entry[list].as_array().map_or(&[][..], Vec::as_slice);
        let phrases = said[list].as_array().map_or(&[][..], Vec::as_slice);
        if !phrases.is_empty() {
            assert_eq!(rows.len(), phrases.len(), "{list}: {entry:#}");
        }
        for (i, row) in rows.iter().enumerate() {
            let label = row["label"].as_str().unwrap();
            let value = row["value"].as_str().unwrap();
            let (label_is_ours, value_phrases) = match label {
                // The requester supplies the card's facts and the automation's capability rows.
                _ if list == "facts" && !matches!(kind, "tool_permission" | "macos_permission") => {
                    (false, 0)
                }
                _ if list == "details" && i < capability_rows => (false, 0),
                // These values are names, paths, a revision, a command, or somebody else's words.
                "Command"
                | "Folder"
                | "Folders"
                | "Paths"
                | "What for"
                | "Always allowed programs"
                | "Project"
                | "Also in its worktrees"
                | "Goes back to version"
                | "New program"
                | "About"
                | "Permission"
                | "Reason" => (true, 0),
                "Action" => (true, usize::from(known_action)),
                // A raw pattern isn't a sentence either.
                "Covers" => (true, usize::from(value.ends_with(" and everything in it"))),
                "Setting" | "Settings file" | "How long" | "Computers" | "No longer counts"
                | "Kept by" | "Removed on" => (true, 1),
                // Vault access uses the program's name for the label.
                _ if kind == "vault_access" => (false, 1),
                // The label of a saved secret line is the secret's name.
                _ if kind == "secret_use"
                    || (kind == "flow_install" && value.starts_with("Sent only to ")) =>
                {
                    (false, value.split(" · ").count())
                }
                // A permission row starts with its subject, followed by its rights and scope.
                // Sign-in also gets its own phrase even though it doesn't have a separate clause.
                _ => (
                    true,
                    value.split(" · ").count()
                        + usize::from(value.contains(" · Can send: Sign in with this login")),
                ),
            };
            let phrase = phrases.get(i).unwrap_or(&Value::Null);
            assert_eq!(
                phrase["l"]["c"].is_string(),
                label_is_ours,
                "{list}[{i}]: {entry:#}"
            );
            assert_eq!(
                phrase["p"].as_array().map_or(0, Vec::len),
                value_phrases,
                "{list}[{i}]: {entry:#}"
            );
            for value in phrase["p"].as_array().into_iter().flatten() {
                assert!(value["c"].is_string(), "{list}[{i}]: {entry:#}");
            }
        }
    }
}
