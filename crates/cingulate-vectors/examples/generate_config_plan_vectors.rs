#[path = "../tests/support/config_plan.rs"]
mod config_plan;
#[path = "../tests/support/mod.rs"]
mod support;

#[path = "support/output.rs"]
mod output;

#[tokio::main]
async fn main() {
    let source = support::corpus(config_plan::CORPUS);
    output::config_plan(
        &source,
        "generate_config_plan_vectors",
        config_plan::generate(),
        output::ConfigPlanFiles::WithFrozen(config_plan::FROZEN),
    )
    .await;
}
