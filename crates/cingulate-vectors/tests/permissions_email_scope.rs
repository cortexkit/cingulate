#[path = "support/permissions_email_scope.rs"]
mod email;
#[path = "support/permissions.rs"]
mod served_permissions;

use serde_json::{json, Value};

#[tokio::test]
async fn permissions_email_scope_handler_matches_served_vectors() {
    for (name, actual) in email::served_cases().await {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../test-vectors/permissions-email-scope-v1/{name}.json"
        ));
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{name}: {error}"));
        let expected: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected, "{name}");
        if name == "served-list-malformed" {
            for module in actual["reply"]["modules"].as_array().unwrap() {
                let id = module["module"].as_str().unwrap();
                let mut expected = actual["provider_replies"][id]["grants"].clone();
                for row in expected.as_array_mut().unwrap() {
                    row.as_object_mut().unwrap().remove("email_scope").unwrap();
                }
                assert_eq!(
                    module,
                    &json!({"module":id,"status":"ok","grants":expected})
                );
            }
        }
    }
}

#[tokio::test]
async fn reader_features_gate_email_scope_before_versioning() {
    let rows = email::standard_rows();
    let handler = email::handler(rows.clone());
    let new = email::list(&handler, email::opted_in()).await.unwrap();
    for module in new["modules"].as_array().unwrap() {
        assert_eq!(
            module["grants"],
            json!(rows[module["module"].as_str().unwrap()])
        );
    }

    let old = email::list(&handler, json!({})).await.unwrap();
    assert!(
        old["modules"].as_array().unwrap().iter().all(|module| {
            module["grants"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row.get("email_scope").is_none())
        }),
        "legacy reader received email_scope"
    );
    let mut without_scope = new["modules"].clone();
    for module in without_scope.as_array_mut().unwrap() {
        for row in module["grants"].as_array_mut().unwrap() {
            row.as_object_mut().unwrap().remove("email_scope").unwrap();
        }
    }
    assert_eq!(old["modules"], without_scope);
    assert_ne!(old["version"], new["version"]);
    assert_eq!(
        email::list(&handler, json!({"since_version":new["version"]}))
            .await
            .unwrap(),
        old
    );
    for features in [json!([]), json!(["unrelated"])] {
        let unchanged = email::list(
            &handler,
            json!({"clientFeatures":features,"since_version":old["version"]}),
        )
        .await
        .unwrap();
        assert_eq!(
            unchanged,
            json!({"version":old["version"],"unchanged":true})
        );
    }
    let unchanged = email::list(
        &handler,
        json!({"clientFeatures":["unrelated","email-scope"],"since_version":new["version"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        unchanged,
        json!({"version":new["version"],"unchanged":true})
    );
    for invalid in [Value::Null, json!("email-scope"), json!(["email-scope", 1])] {
        let err = email::list(&handler, json!({"clientFeatures":invalid}))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            json!({"code":"elicitation_invalid_request","message":"clientFeatures must be an array of strings"})
        );
    }
}
