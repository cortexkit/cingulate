//! English for permission phrases that appear on both cards and history rows.
use serde_json::Value;

pub fn label(code: &str) -> Option<&'static str> {
    Some(match code {
        "action" => "Action",
        "command" => "Command",
        "covers" => "Covers",
        "folder" => "Folder",
        "files_and_folders" => "Files and folders",
        "reason" => "Reason",
        _ => return None,
    })
}

pub fn value(code: &str, values: &Value) -> Option<String> {
    Some(match code {
        "reads_files" => "Reads files".into(),
        "changes_files" => "Changes files".into(),
        "runs_command" => "Runs a command".into(),
        "everything" => "Everything".into(),
        "folder_and_everything" => format!(
            "{} and everything in it",
            values["folder"].as_str().unwrap()
        ),
        _ => return None,
    })
}
