//! The phrases of the cards that Approvals writes itself, for the published list. An app
//! that has them in the person's language shows the whole card in it.
//!
//! A code is on cards that people answer, so it never changes its meaning. Another sentence
//! gets another code. A code that no card gets any more stays here as `retired`: an app
//! can still show cards of an older Approvals on another computer.
use cortexkit_causes::{StaticPhraseDefinition as Phrase, StaticValueSpec as Value, ValueType};

const fn name(value: &'static str) -> Value {
    Value::new(value, ValueType::Name)
}

const WHO: Value = Value::choice("who", &["named", "unnamed", "session"]);
const ASKER: Value = name("asker").optional();
const LEAD: Value = name("lead");
const COUNT: Value = Value::new("count", ValueType::Count);
const FOLDER: Value = name("folder");
const PATH: Value = name("path");
const SECRET: Value = name("secret");
const PLACES: Value = name("places");
const ACTION_NAMES: Value = name("what");
const MODULE: Value = Value::thing("module", "module");
const COMPUTER: Value = Value::thing("computer", "computer");
const COMPUTERS: Value = Value::new("computers", ValueType::Count);
const SUBJECT: Value = Value::thing("subject", "subject");
const RESOURCE: Value = Value::thing("resource", "resource");

const LASTING: &str = "Allows it until the person takes it back.";
const WHILE_WORKER: &str = "Start with the time limit: this permission ends when the worker finishes, and the end of the label can be cut off on a phone.";
/// On buttons of 0.89.0.
const WHILE_OLD: &str = "Allows it until this worker has finished its task, not longer.";

pub(super) const PHRASES: &[Phrase] = &[
    Phrase::new("recovery_transfer", "title", "The title of the card asking whether to give a recovery key to another computer."),
    Phrase::new("give_recovery_key_question", "sentence", "Ask whether to give the recovery key of sender to receiver. Both are the signed display names of computers.")
        .with_values(&[name("sender"), name("receiver")]),
    Phrase::new("recovery_transfer_from", "label", "From: introduces the computer giving its recovery key."),
    Phrase::new("recovery_transfer_to", "label", "To: introduces the computer receiving the recovery key."),
    Phrase::new("recovery_transfer_opens", "label", "What it opens: introduces what can be unlocked with the recovery key."),
    Phrase::new("recovery_transfer_later", "label", "Later: introduces a consequence that still holds after removal."),
    Phrase::new("computer_with_id", "value", "Show the computer name followed by its id in parentheses. id is either the full fingerprint or a suffix that already includes the ellipsis.")
        .with_values(&[name("computer"), name("id")]),
    Phrase::new("recovery_key_opens", "value", "Any cloud backup or copy of a vault that this key protects can be opened, including keys in that copy that the person has chosen to keep on one computer only."),
    Phrase::new("recovery_key_stays", "value", "Removing receiver doesn't take the key back. receiver is the signed name of the receiving computer.")
        .with_values(&[name("receiver")]),
    Phrase::new("give_recovery_key", "button", "Give the recovery key to the computer shown on the card."),
    Phrase::new("decline", "button", "Decline the request on the card; nothing is given."),
    Phrase::new("history_revoked", "title", "Starts a history summary when a person revoked a permission. The text of the permission follows separately."),
    Phrase::new("history_denial_removed", "title", "Starts a history summary when a person removed a local Don't allow rule."),
    Phrase::new("history_denials_lifted", "title", "Starts a history summary when a person took back one or more Don't allow rules everywhere. Use the singular form when count is one.")
        .with_values(&[COUNT]),
    Phrase::new("a_permission_in", "value", "A permission whose listing supplied no display text. module is the part that kept the permission.")
        .with_values(&[MODULE]),
    Phrase::new("and_more", "value", "A separate part of a history summary or detail reporting count other permissions.")
        .with_values(&[COUNT]),
    Phrase::new("about", "label", "Introduces what the removed permission concerned, such as a saved key or an account."),
    Phrase::new("permission", "label", "Introduces the description of a permission that was revoked."),
    Phrase::new("do_not_allow_rule", "label", "Introduces a Don't allow rule in a history entry about several removals."),
    Phrase::new("kept_by", "label", "Introduces the part of CortexKit that kept the permission."),
    Phrase::new("revoked_on", "label", "Introduces the computer or computers where a permission was revoked."),
    Phrase::new("removed_on", "label", "Introduces the computer or computers where a Don't allow rule was removed."),
    Phrase::new("revoked_with", "label", "Introduces the action that also revoked a permission, such as switching off a plugin."),
    Phrase::new("removed_with", "label", "Introduces the action that also removed a Don't allow rule."),
    Phrase::new("no_longer_counts", "label", "Introduces the sentence of a lifted Don't allow rule. The rule no longer applies."),
    Phrase::new("module_name", "value", "The name of the part of CortexKit that kept a removed permission. Use your own name for that part if you know it.")
        .with_values(&[MODULE]),
    Phrase::new("this_computer", "value", "Only the computer the history entry comes from. A phone may name that computer instead."),
    Phrase::new("all_computers", "value", "The permission or rule was removed on all the person's computers."),
    Phrase::new("by_plugin_off", "value", "A permission or rule ended when the person switched off a plugin."),
    Phrase::new("by_server", "value", "A permission or rule ended when the person removed a tool server."),
    Phrase::new("by_server_change", "value", "A permission or rule ended when the person accepted a change to a tool server."),
    Phrase::new("by_ability_off", "value", "A permission or rule ended when the person switched off an ability."),
    Phrase::new("by_ability_reduced", "value", "A permission or rule ended when the person kept fewer choices for an ability."),
    Phrase::new("by_plugin_only_read", "value", "A permission ended when the person chose the level Only read for a Fonso and a plugin. Use the words that your own page shows for that level."),
    Phrase::new("by_command_line", "value", "The person gave or ended a permission or rule with a command in the terminal and verified that it's them."),
    Phrase::new("by_command", "value", "A command on the computer gave or ended a permission or rule. Nobody was asked to verify it's them, so it could have been the person, a Fonso or a script."),
    Phrase::new("every_fonso", "value", "A lifted rule had applied to every Fonso. Used as a separate part of the summary."),
    Phrase::new("answer_revoked", "value", "The finished answer for a revoked permission."),
    Phrase::new("answer_removed", "value", "The finished answer for removal of a local Don't allow rule."),
    Phrase::new("answer_allowed_again", "value", "The finished answer after a shared Don't allow rule was lifted."),
    Phrase::new("history_allowed", "title", "Starts a history summary when a person gave a permission on a page. The text of the permission follows separately."),
    Phrase::new("history_denial_given", "title", "Starts a history summary when a person set a Don't allow rule on a page. The text of the rule follows separately."),
    Phrase::new("allowed_with", "label", "Introduces the action that gave the permission: Allowed with."),
    Phrase::new("set_with", "label", "Introduces the action that set the Don't allow rule: Set with."),
    Phrase::new("counts_on", "label", "Introduces the computer or computers where a permission or Don't allow rule applies: Counts on."),
    Phrase::new("by_plugin_on", "value", "The person switched the plugin on."),
    Phrase::new("by_plugin_read_and_write", "value", "The person chose the level Read and write for a Fonso and a plugin. Use the words that your own page shows for that level."),
    Phrase::new("by_server_added", "value", "The person added the tool server."),
    Phrase::new("by_rule_added", "value", "The person added the rule."),
    Phrase::new("by_ability_on", "value", "The person switched the ability on."),
    Phrase::new("by_ability_widened", "value", "The person kept more choices for the ability."),
    Phrase::new("by_ability_changed", "value", "The person changed the choices for abilities."),
    Phrase::new("everyone_in", "value", "The holder of the removed permission was everyone in the named project.")
        .with_values(&[name("project")]),
    Phrase::new("you", "value", "The removed permission belonged to the person looking at the history."),
    Phrase::new("stopped_by_a_denial", "sentence", "On the Permissions page, a permission has no effect because a Don't allow rule that isn't in the list stops it."),
    Phrase::new("revoke_only_here", "sentence", "On the Permissions page, Approvals cannot read which computers a permission covers and can offer to revoke it only on this computer."),
    Phrase::new(
        "a_worker_wants_to_change",
        "sentence",
        "The question on the card: somebody wants to change this file or folder. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, PATH]),
    Phrase::new(
        "a_worker_wants_to_change_in",
        "sentence",
        "The question when several files or folders in one folder are to be changed. count is 2 or more. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, COUNT, FOLDER]),
    Phrase::new(
        "a_worker_wants_to_change_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "a_worker_wants_to_change_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD]),
    Phrase::new(
        "a_worker_wants_to_read",
        "sentence",
        "The question on the card: somebody wants to read this file or folder. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, PATH]),
    Phrase::new(
        "a_worker_wants_to_read_in",
        "sentence",
        "The question when several files or folders in one folder are to be read. count is 2 or more. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, COUNT, FOLDER]),
    Phrase::new(
        "a_worker_wants_to_read_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "a_worker_wants_to_read_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD]),
    Phrase::new(
        "a_worker_wants_to_run",
        "sentence",
        "The question about a command. command stands exactly as it would run. One of the workers of the Fonso lead asks.",
    )
    .with_values(&[LEAD, name("command")]),
    Phrase::new("action", "label", "Label of a fact: what is to be done, such as \"Reads files\"."),
    Phrase::new("allow_changes_covered_for_worker", "button", WHILE_OLD).retired(),
    Phrase::new("allow_changes_for_worker", "button", WHILE_OLD).with_values(&[name("file")]).retired(),
    Phrase::new("allow_changes_in_for_worker", "button", WHILE_OLD).with_values(&[FOLDER]).retired(),
    Phrase::new("allow_commands_in_for_worker", "button", WHILE_OLD).with_values(&[FOLDER]).retired(),
    Phrase::new(
        "allow_commands_like_for_worker",
        "button",
        WHILE_OLD,
    )
    .with_values(&[name("pattern")])
    .retired(),
    Phrase::new("allow_every_command_for_worker", "button", WHILE_OLD).retired(),
    Phrase::new("allow_once", "button", "Allows this one request."),
    Phrase::new("allow_reading_covered_for_worker", "button", WHILE_OLD).retired(),
    Phrase::new("allow_reading_for_worker", "button", WHILE_OLD).with_values(&[name("file")]).retired(),
    Phrase::new("allow_reading_in_for_worker", "button", WHILE_OLD).with_values(&[FOLDER]).retired(),
    Phrase::new("allow_this_command_for_worker", "button", WHILE_OLD).retired(),
    Phrase::new("always_allow_changes", "button", LASTING).with_values(&[name("file")]),
    Phrase::new("always_allow_changes_covered", "button", LASTING),
    Phrase::new("always_allow_changes_in", "button", LASTING).with_values(&[FOLDER]).retired(),
    Phrase::new(
        "always_allow_changes_to_everything_in", "button",
        "Allows changes to everything in this folder until the person takes the permission back.",
    ).with_values(&[FOLDER]),
    Phrase::new("always_allow_commands_in", "button", LASTING).with_values(&[FOLDER]).retired(),
    Phrase::new("always_allow_commands_like", "button", LASTING).with_values(&[name("pattern")]).retired(),
    Phrase::new("always_allow_every_command", "button", LASTING).retired(),
    Phrase::new(
        "always_allow_programs",
        "button",
        "Lets the programs shown on the card run outside the sandbox in this project, until the person takes it back.",
    ),
    Phrase::new("always_allow_reading", "button", LASTING).with_values(&[name("file")]),
    Phrase::new("always_allow_reading_covered", "button", LASTING),
    Phrase::new(
        "always_allow_reading_everything_in", "button",
        "Allows reading everything in this folder until the person takes the permission back.",
    ).with_values(&[FOLDER]),
    Phrase::new("always_allow_reading_in", "button", LASTING).with_values(&[FOLDER]).retired(),
    Phrase::new("always_allow_this_command", "button", LASTING).retired(),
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
    Phrase::new("paths", "label", "Label of a fact: one or more files or folders.").retired(),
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
        "runs_outside_sandbox",
        "sentence",
        "What it means when a command runs without the limits. level is the name of the limits that would count otherwise.",
    )
    .with_values(&[Value::choice("level", &["credentials", "standard", "strict"])])
    .retired(),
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
        "The question on the card: somebody wants to change this file or folder. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, PATH]),
    Phrase::new(
        "wants_to_change_in",
        "sentence",
        "The question when several files or folders in one folder are to be changed. count is 2 or more. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, COUNT, FOLDER]),
    Phrase::new(
        "wants_to_change_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "wants_to_change_unknown",
        "sentence",
        "The question when the request names no file. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER])
    .retired(),
    Phrase::new(
        "wants_to_change_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER]),
    Phrase::new(
        "wants_to_read",
        "sentence",
        "The question on the card: somebody wants to read this file or folder. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, PATH]),
    Phrase::new(
        "wants_to_read_in",
        "sentence",
        "The question when several files or folders in one folder are to be read. count is 2 or more. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, COUNT, FOLDER]),
    Phrase::new(
        "wants_to_read_these",
        "sentence",
        "The question when the files or folders are in different places. paths has all of them, count is how many. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, COUNT, Value::new("paths", ValueType::Names)]),
    Phrase::new(
        "wants_to_read_unknown",
        "sentence",
        "The question when the request names no file. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER])
    .retired(),
    Phrase::new(
        "wants_to_read_unnamed_file",
        "sentence",
        "The question when the request names no file. Warn the person to allow it only if they expected it. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER]),
    Phrase::new(
        "wants_to_run",
        "sentence",
        "The question about a command. command stands exactly as it would run. With who = named, asker is its name.",
    )
    .with_values(&[WHO, ASKER, name("command")]),
    Phrase::new(
        "worker_permission",
        "title",
        "Title of the same card when a worker of a Fonso asks.",
    ),
    Phrase::new(
        "warning",
        "label",
        "Label of a row in the history: a sentence that the card showed as a warning before the person answered.",
    ),
    Phrase::new("what_for", "label", "Beside the reason someone gave for asking, in their own words."),
    Phrase::new("always_programs", "label", "Beside the programs allowed to run outside the sandbox in this project."),
    Phrase::new("project", "label", "Beside the project's folder, where this permission counts."),
    Phrase::new("also_in_worktrees", "label", "Beside the project's worktree folders, where this permission also counts."),
    Phrase::new("setting", "label", "Beside a setting that a request would change."),
    Phrase::new("settings_file", "label", "Beside a description of a settings file change."),
    Phrase::new("back_to_version", "label", "Beside the saved settings version that this change would restore."),
    Phrase::new("new_program", "label", "Beside the program that would be added to the vault."),
    Phrase::new("how_long", "label", "Beside the duration of a permission."),
    Phrase::new("computers", "label", "Beside the names of the computers where these permissions count."),
    Phrase::new("history_run_outside_sandbox", "title", "The history of a request to run a command outside the sandbox."),
    Phrase::new("history_use_secret", "title", "A request to use a saved secret. secret is its name; places are the destinations it may be sent to, several with commas.")
        .with_values(&[SECRET, PLACES]),
    Phrase::new("history_sign_in_with", "title", "A request to sign in with a saved login. secret is its name; places are the sites to sign in to, several with commas.")
        .with_values(&[SECRET, PLACES]),
    Phrase::new("history_use_secret_for_sudo", "title", "A request to use a saved password with sudo. secret is the saved password's name, not the password.")
        .with_values(&[SECRET]),
    Phrase::new("history_use_secret_for_program", "title", "A request to run program with a saved password named secret.")
        .with_values(&[SECRET, name("program")]),
    Phrase::new("history_use_secret_for_ssh", "title", "A request to connect with SSH. secret is the saved key's name, user is the account on the other computer, and host is its address.")
        .with_values(&[SECRET, name("user"), name("host")]),
    Phrase::new("history_use_secrets", "title", "A request to use several saved secrets at once. count is how many.")
        .with_values(&[COUNT]),
    Phrase::new("history_install_package", "title", "A request to install a package. package is the package's name and version is its release number.")
        .with_values(&[name("package"), name("version")]),
    Phrase::new("history_install_automation", "title", "A request to install or update an automation. automation is the name shown on the request, including its version if supplied.")
        .with_values(&[name("automation")]),
    Phrase::new("history_let_program_use_vault", "title", "A request to add a new program to the vault. program is its name in the vault.")
        .with_values(&[name("program")]),
    Phrase::new("history_give_program_more_access", "title", "A request to let a program already in the vault see or read more. program is its name in the vault.")
        .with_values(&[name("program")]),
    Phrase::new("history_recovery_file", "title", "A request to make a recovery passkey file for a computer. computer is the computer whose vault can be recovered.")
        .with_values(&[COMPUTER]),
    Phrase::new("history_change_settings", "title", "A request to change the settings of one installed module, module.")
        .with_values(&[MODULE]),
    Phrase::new("history_change_settings_of_several", "title", "A request to change the settings of several installed modules. modules has their English names, with commas.")
        .with_values(&[name("modules")]),
    Phrase::new("history_change_service_settings", "title", "A request to change settings of the CortexKit service itself, not settings of an installed module."),
    Phrase::new("history_run_command", "title", "A request to run a command. command is the command as typed.")
        .with_values(&[name("command")]),
    Phrase::new("history_run_command_more", "title", "A request to run a command with several lines. command is its first line; end with an ellipsis to show there is more.")
        .with_values(&[name("command")]),
    Phrase::new("history_read_path", "title", "A request to read one file or folder. path is its full path.")
        .with_values(&[PATH]),
    Phrase::new("history_change_path", "title", "A request to change one file or folder. path is its full path.")
        .with_values(&[PATH]),
    Phrase::new("history_read_files_in", "title", "A request to read several files or folders in one folder. count is how many, and folder is the parent folder they share.")
        .with_values(&[COUNT, FOLDER]),
    Phrase::new("history_change_files_in", "title", "A request to change several files or folders in one folder. count is how many, and folder is the parent folder they share.")
        .with_values(&[COUNT, FOLDER]),
    Phrase::new("history_read_files", "title", "A request to read files or folders in different places. count is how many.")
        .with_values(&[COUNT]),
    Phrase::new("history_change_files", "title", "A request to change files or folders in different places. count is how many.")
        .with_values(&[COUNT]),
    Phrase::new("history_read_unnamed_file", "title", "A request to read a file when the request named no file."),
    Phrase::new("history_change_unnamed_file", "title", "A request to change a file when the request named no file."),
    Phrase::new("history_permission", "title", "One permission. subject is what's being used: is=named is an ability, account or credential; is=secret adds the word Secret. place says how resource relates to the subject: none has no resource; in is a folder, repository or account; to is an email destination; on is a website. what=nothing gives no action clause; named names one or two actions in named, with a comma; read, change, send and their combinations summarize the actions. sent_only_to limits use to places; sign_in_to uses places as login sites; sudo_on names sudo_computer. holder says who may use it: a Fonso alone, that Fonso and its workers, a project, an automation or package (who), or the whole computer (no who). computers counts where the permission applies; computer names the single computer when the count is one.")
        .with_values(&[
            SUBJECT, Value::choice("is", &["named", "secret"]), Value::choice("place", &["none", "in", "to", "on"]), RESOURCE.optional(),
            Value::choice("what", &["nothing", "named", "read", "change", "send", "read_change", "read_send", "change_send", "all_three", "sent_only_to", "sign_in_to", "sudo_on"]),
            name("named").optional(), PLACES.optional(), Value::thing("sudo_computer", "computer").optional(),
            Value::choice("holder", &["fonso", "fonso_and_workers", "project", "automation", "package", "computer"]), name("who").optional(), COMPUTERS, COMPUTER.optional(),
        ]),
    Phrase::new("history_permissions", "title", "Several permissions. count is how many permissions. fonsos and automations count the distinct Fonsos and automations they are for, where those are the only holders. computers counts where they apply; computer names the single computer when the count is one.")
        .with_values(&[COUNT, Value::new("fonsos", ValueType::Count).optional(), Value::new("automations", ValueType::Count).optional(), COMPUTERS, COMPUTER.optional()]),
    Phrase::new("history_deleted", "title", "The history's own record that the person deleted the history on this computer."),
    Phrase::new("once", "value", "How long the approval lasts: for one use."),
    Phrase::new("for_an_hour", "value", "How long the approval lasts: one hour."),
    Phrase::new("for_a_day", "value", "How long the approval lasts: one day."),
    Phrase::new("until_revoked", "value", "How long the approval lasts: until the person takes it back."),
    Phrase::new("sent_to", "value", "The secret may be sent to these destinations only. places has the destinations, several with commas.")
        .with_values(&[PLACES]),
    Phrase::new("sign_in_with_this_login", "value", "A saved login may be used to sign in, rather than to read its secret."),
    Phrase::new("used_by_sudo_on", "value", "A password may be used with sudo on computer, the named computer where the command runs.")
        .with_values(&[COMPUTER]),
    Phrase::new("used_by_program_on", "value", "The named program gets a saved password on computer, the named computer where it runs.")
        .with_values(&[name("program"), COMPUTER]),
    Phrase::new("program_path", "label", "Beside the program's path, as the command names it."),
    Phrase::new("program_file", "label", "Beside the path of the file that really runs, when the program's path is only a link to it."),
    Phrase::new("arguments", "label", "Beside the program's arguments, one per line."),
    Phrase::new("no_arguments", "value", "Beside Arguments when there are no arguments."),
    Phrase::new("used_by_ssh_for", "value", "A key may be used to connect with SSH. user is the account, host is the address and port is the numeric network port.")
        .with_values(&[name("user"), name("host"), name("port")]),
    Phrase::new("may_read_entry", "value", "The program may read one saved entry. entry is its name in the vault.")
        .with_values(&[name("entry")]),
    Phrase::new("may_read_category", "value", "The program may read all saved entries in category, the name of a vault category.")
        .with_values(&[name("category")]),
    Phrase::new("may_see_entry", "value", "The program may see that the saved entry exists but not read it. entry is its name in the vault.")
        .with_values(&[name("entry")]),
    Phrase::new("may_see_category", "value", "The program may list the entries in category, the name of a vault category, but not read them.")
        .with_values(&[name("category")]),
    Phrase::new("safety_level", "value", "The setting that decides which restrictions apply when a Fonso runs a command."),
    Phrase::new("all_settings", "value", "A change that replaces all settings of module, the installed module whose settings could not be read.")
        .with_values(&[MODULE]),
    Phrase::new("setting_name", "value", "One changed setting. module is the installed module, setting is the setting's display name or path, and project is present if this is a project-specific setting.")
        .with_values(&[MODULE, name("setting"), name("project").optional()]),
    Phrase::new("module_declares", "value", "A change to what a module declares. If supplied, module is the affected installed module.")
        .with_values(&[MODULE.optional()]),
    Phrase::new("service_settings", "value", "A change to the CortexKit service's settings. If supplied, module is the installed module named beside it.")
        .with_values(&[MODULE.optional()]),
    Phrase::new("reviewed_program", "value", "A change to the program that was reviewed. If supplied, module is the installed module it belongs to.")
        .with_values(&[MODULE.optional()]),
    Phrase::new("settings_file_only", "value", "A change to the settings file but not to a setting. If supplied, module is the affected installed module.")
        .with_values(&[MODULE.optional()]),
    Phrase::new("program_changed", "value", "The program that module, an installed module, runs has changed. No individual program name was given.")
        .with_values(&[MODULE]),
    Phrase::new("program", "value", "The program that module, an installed module, will run. program is as named in its launch settings.")
        .with_values(&[MODULE, name("program")]),
    Phrase::new("settings_file_changes", "value", "The request changes a settings file. file is its name and folder is the folder containing it.")
        .with_values(&[name("file"), FOLDER]),
    Phrase::new("settings_file_accepted", "value", "The request adopts a settings file without changing it. file is its name and folder is the folder containing it.")
        .with_values(&[name("file"), FOLDER]),
    Phrase::new("settings_file_deletion_accepted", "value", "The request accepts that a settings file was deleted. file is its name and folder is where it was kept.")
        .with_values(&[name("file"), FOLDER]),
    Phrase::new("holder_computer", "label", "The permission is for a whole computer rather than for a Fonso or an automation. computer is that computer, if it's one: a phone can show the history of another computer than the one that the person thinks of as this one.")
        .with_values(&[COMPUTER.optional()]),
    Phrase::new("named_in", "value", "subject is an ability or account; resource is where it may be used, such as a repository or folder.")
        .with_values(&[SUBJECT, RESOURCE]),
    Phrase::new("named_to", "value", "subject is an ability for sending messages; resource is the recipient or destination it is allowed to send to.")
        .with_values(&[SUBJECT, RESOURCE]),
    Phrase::new("named_on", "value", "subject is an ability; resource is the website on which it may be used.")
        .with_values(&[SUBJECT, RESOURCE]),
    Phrase::new("named_secret", "value", "The subject of a permission that uses a saved secret. secret is its name, not the secret itself.")
        .with_values(&[SECRET]),
    Phrase::new("can_read", "value", "The permission allows reading. what has the names of the read actions or action groups, several with commas; they stay in English.")
        .with_values(&[ACTION_NAMES]),
    Phrase::new("can_change", "value", "The permission allows changes. what has the names of the change actions or action groups, several with commas; they stay in English.")
        .with_values(&[ACTION_NAMES]),
    Phrase::new("can_send", "value", "The permission allows sending. what has the names of the send actions or action groups, several with commas; they stay in English.")
        .with_values(&[ACTION_NAMES]),
    Phrase::new("can_read_label", "label", "Beside the names of the read actions or action groups a permission allows."),
    Phrase::new("can_change_label", "label", "Beside the names of the change actions or action groups a permission allows."),
    Phrase::new("can_send_label", "label", "Beside the names of the send actions or action groups a permission allows."),
    Phrase::new("automation_version", "value", "The permission applies only to version, the automation's numeric version, on computer, the named computer where it is installed.")
        .with_values(&[name("version"), COMPUTER]),
    Phrase::new("covers_workers", "value", "The permission applies to the Fonso and all of its workers."),
    Phrase::new("covers_fonso_only", "value", "The permission applies to the Fonso alone and excludes its workers."),
    Phrase::new("answer_not_allowed", "value", "The finished answer did not allow the request."),
    Phrase::new("answer_in_part", "value", "The finished answer allowed some but not all of what was requested."),
    Phrase::new("answer_once", "value", "The finished answer allowed one use."),
    Phrase::new("answer_for_an_hour", "value", "The finished answer allowed it for one hour."),
    Phrase::new("answer_for_a_day", "value", "The finished answer allowed it for one day."),
    Phrase::new("answer_for_this_run", "value", "The finished answer allowed the remaining steps of this one run."),
    Phrase::new("answer_for_this_task", "value", "The finished answer allowed it for this task only."),
    Phrase::new("answer_for_this_worker", "value", "The finished answer allowed it until this worker ends."),
    Phrase::new("answer_always", "value", "The finished answer allowed it until someone takes the permission back."),
    Phrase::new("answer_allowed", "value", "The finished answer allowed the request. This does not say how long."),
    Phrase::new("answer_deleted", "value", "The finished answer deleted the approval history."),
];
