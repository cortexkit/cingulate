//! Cards for a change of settings and for a command outside the sandbox.
//!
//! The tests are in `tests/config_and_sandbox/`, one module for each subject. They form one program
//! because every test program links all of Approvals, which costs more than most of
//! the tests themselves.

#[path = "support/config_plan.rs"]
mod config_plan;
#[path = "support/config_plan_authors.rs"]
#[allow(dead_code)]
mod config_plan_authors;
#[path = "support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "support/config_plan_filed.rs"]
mod config_plan_filed;
#[path = "support/config_plan_files.rs"]
mod config_plan_files;
#[allow(dead_code)]
#[path = "support/config_plan_local.rs"]
mod config_plan_local;
#[path = "support/config_plan_texts.rs"]
mod config_plan_texts;
#[path = "support/config_plan_waiting.rs"]
mod config_plan_waiting;
#[path = "support/frozen_corpus.rs"]
mod frozen_corpus;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/sandbox_escape.rs"]
mod sandbox_escape;
#[path = "support/sandbox_escape_desktop.rs"]
mod sandbox_escape_desktop;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;
#[path = "support/whole_corpus.rs"]
mod whole_corpus;

mod config_and_sandbox {
    mod config_plan;
    mod config_plan_authors;
    mod config_plan_desktop;
    mod config_plan_filed;
    mod config_plan_files;
    mod config_plan_local;
    mod config_plan_texts;
    mod config_plan_waiting;
    mod sandbox_escape;
    mod sandbox_escape_desktop;
}
