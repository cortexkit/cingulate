use crate::config_plan_desktop;
use crate::frozen_corpus;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn config_plan_desktop_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_desktop::CORPUS);
    let mut files = config_plan_desktop::generate().await;
    frozen_corpus::extend(&root, config_plan_desktop::FROZEN, &mut files);
    whole_corpus::check(&root, files);
}
