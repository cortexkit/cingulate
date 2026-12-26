#[path = "../tests/support/config_plan.rs"]
mod config_plan;
#[path = "../tests/support/config_plan_desktop.rs"]
mod config_plan_desktop;
#[path = "../tests/support/config_plan_files.rs"]
mod config_plan_files;
#[path = "../tests/support/config_plan_local.rs"]
#[allow(dead_code)]
mod config_plan_local;
#[path = "../tests/support/phone.rs"]
#[allow(dead_code)]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "../tests/support/watch_pending.rs"]
#[allow(dead_code)]
mod watch_pending;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    let source = support::corpus(config_plan_files::CORPUS);
    output::config_plan(
        &source,
        "generate_config_plan_files_vectors",
        config_plan_files::generate(&source),
        output::ConfigPlanFiles::Complete("files from the Cingulate handler and manifest"),
    )
    .await;
}
