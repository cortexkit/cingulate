//! The phrases of the cards that Approvals writes itself, for the published list. An app
//! that has them in the person's language shows the whole card in it.
//!
//! A code is on cards that people answer, so it never changes its meaning. Another sentence
//! gets another code.
use cortexkit_causes::{StaticPhraseDefinition as Phrase, StaticValueSpec as Value, ValueType};

const fn name(value: &'static str) -> Value {
    Value::new(value, ValueType::Name)
}

const WHO: Value = Value::choice("who", &["named", "unnamed", "session", "worker_of"]);
const ASKER: Value = name("asker").optional();
const LEAD: Value = name("lead").optional();
const COUNT: Value = Value::new("count", ValueType::Count);
const FOLDER: Value = name("folder");
const PATH: Value = name("path");

const LASTING: &str = "Allows it until the person takes it back.";
const WHILE_WORKER: &str = "Start with the time limit: this permission ends when the worker finishes, and the end of the label can be cut off on a phone.";

pub(super) const PHRASES: &[Phrase] = &[
    Phrase::new("action", "label", "Label of a fact: what is to be done, such as \"Reads files\"."),
    Phrase::new("allow_once", "button", "Allows this one request."),
    Phrase::new("always_allow_changes", "button", LASTING).with_values(&[name("file")]),
    Phrase::new("always_allow_changes_covered", "button", LASTING),
    Phrase::new(
        "always_allow_changes_to_everything_in", "button",
        "Allows changes to everything in this folder until the person takes the permission back.",
    ).with_values(&[FOLDER]),
    Phrase::new("always_allow_reading", "button", LASTING).with_values(&[name("file")]),
    Phrase::new("always_allow_reading_covered", "button", LASTING),
    Phrase::new(
        "always_allow_reading_everything_in", "button",
        "Allows reading everything in this folder until the person takes the permission back.",
    ).with_values(&[FOLDER]),
    Phrase::new(
        "always_let_programs_run_outside",
        "button",
        "Lets the programs shown on the card run outside the sandbox in this project, until the person takes it back.",
    ),
    Phrase::new("changes_files", "value", "Beside the label Action."),
    Phrase::new("command", "label", "Label of a fact: a command."),
    Phrase::new(
        "command_not_read_in_full",
        "sentence",
        "A note under the command. AFT is the part of CortexKit that runs commands (Agent Foundational Toolkit).",
    ),
    Phrase::new(
        "covers",
        "label",
        "Label of a fact: what the lasting answer allows. Some buttons name this label in quotation marks.",
    ),
    Phrase::new("do_not_allow", "button", "Allows nothing."),
    Phrase::new("do_not_run", "button", "The command does not run."),
    Phrase::new("everything", "value", "Beside the label Covers when the pattern covers everything."),
    Phrase::new("files_and_folders", "label", "Label of a fact: one or more files or folders."),
    Phrase::new("folder", "label", "Label of a fact: a folder."),
    Phrase::new(
        "folder_and_everything",
        "value",
        "Beside the label Covers: the folder with all files and folders in it.",
    )
    .with_values(&[FOLDER]),
    Phrase::new(
        "fonso_note",
        "label",
        "Label of a fact: what the Fonso that leads the worker wrote about the request.",
    ),
    Phrase::new(
        "fonso_permission",
        "title",
        "Title of the card on which a Fonso asks to use a file or to run a command.",
    ),
    Phrase::new(
        "macos_permission",
        "title",
        "Title of the card about a folder that macOS keeps closed for a program.",
    ),
    Phrase::new(
        "program_needs_folder",
        "sentence",
        "The question on the card about a folder that macOS keeps closed.",
    )
    .with_values(&[name("program"), FOLDER]),
    Phrase::new("reads_files", "value", "Beside the label Action."),
    Phrase::new("reason", "label", "Label of a fact: why it is asked, or what helps."),
    Phrase::new("run_once", "button", "Runs this command once outside the sandbox."),
    Phrase::new(
        "run_one_command_outside_sandbox",
        "title",
        "Title of the card about one command that would run without the limits for commands.",
    ),
    Phrase::new("runs_command", "value", "Beside the label Action."),
    Phrase::new(
        "runs_outside_sandbox_level",
        "sentence",
        "What it means when a command runs outside the sandbox. Translate level as the matching settings label: Credentials only, Standard, or Strict.",
    )
    .with_values(&[Value::choice("level", &["credentials", "standard", "strict"])]),
    Phrase::new(
        "session_permission",
        "title",
        "Title of the same card when a quick session asks, a chat without a Fonso.",
    ),
    Phrase::new("shell_command", "label", "What the card outside the sandbox is about."),
    Phrase::new("until_worker_ends_changes", "button", WHILE_WORKER).with_values(&[name("file")]),
    Phrase::new("until_worker_ends_changes_covered", "button", WHILE_WORKER),
    Phrase::new("until_worker_ends_changes_to_everything_in", "button", WHILE_WORKER).with_values(&[FOLDER]),
    Phrase::new("until_worker_ends_reading", "button", WHILE_WORKER).with_values(&[name("file")]),
    Phrase::new("until_worker_ends_reading_covered", "button", WHILE_WORKER),
    Phrase::new("until_worker_ends_reading_everything_in", "button", WHILE_WORKER).with_values(&[FOLDER]),
    Phrase::new(
        "wants_to_change",
        "sentence",
        "The question on the card: somebody wants to change this file or folder. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, PATH]),
    Phrase::new(
        "wants_to_change_in",
        "sentence",
        "The question when several files or folders in one folder are to be changed. count is 2 or more. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, COUNT, FOLDER]),
    Phrase::new(
        "wants_to_change_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "wants_to_change_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD]),
    Phrase::new(
        "wants_to_read",
        "sentence",
        "The question on the card: somebody wants to read this file or folder. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, PATH]),
    Phrase::new(
        "wants_to_read_in",
        "sentence",
        "The question when several files or folders in one folder are to be read. count is 2 or more. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, COUNT, FOLDER]),
    Phrase::new(
        "wants_to_read_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "wants_to_read_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD]),
    Phrase::new(
        "wants_to_run",
        "sentence",
        "The question about a command. command stands exactly as written. With who = named, use asker; with worker_of, say one of lead's workers.",
    )
    .with_values(&[WHO, ASKER, LEAD, name("command")]),
    Phrase::new(
        "worker_permission",
        "title",
        "Title of the same card when a worker of a Fonso asks.",
    ),
];
