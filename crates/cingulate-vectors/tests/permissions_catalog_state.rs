#[path = "support/permissions_catalog_state.rs"]
mod catalog_state;
#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions.rs"]
mod served_permissions;

use std::fs;

use serde_json::{json, Value};

#[tokio::test(start_paused = true)]
async fn catalog_state_vectors_match_the_real_handler() {
    let root = catalog_state::corpus();
    let files = catalog_state::generate().await;
    assert_eq!(fs::read_dir(&root).unwrap().count(), files.len());
    for (name, generated) in files {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_reader_with_the_feature_hears_that_modules_are_missing() {
    let samples = catalog_state::cases().await;
    let cases = samples["cases"].as_object().unwrap();
    assert_eq!(cases.len(), 6);
    for (name, steps) in cases {
        let reply = |step: usize| &steps[step]["reply"];
        let told = |step: usize| reply(step).get("catalog_incomplete").map(Value::as_bool);
        assert_eq!(told(0), Some(Some(true)), "{name}");
        assert_eq!(told(1), Some(Some(true)), "{name}");
        assert_eq!(reply(1)["unchanged"], true, "{name}");
        assert_eq!((told(2), told(3)), (None, None), "{name}");
        // The member doesn't change the version, and nothing else differs.
        let mut without = reply(0).clone();
        without
            .as_object_mut()
            .unwrap()
            .remove("catalog_incomplete");
        assert_eq!(&without, reply(2), "{name}");
        assert_eq!(reply(3)["modules"].as_array().unwrap().len(), 2, "{name}");
        if name.starts_with("no-module") {
            assert_eq!(reply(0)["modules"], json!([]), "{name}");
        }
    }
}
