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
            for (provider, id) in [
                ("plexus", "gmail-missing-connection-id"),
                ("plexus", "gmail-empty-connection-id"),
                ("plexus", "gmail-long-connection-id"),
                ("plexus", "gmail-control-connection-id"),
                ("cerebellum", "mail-forbids-connection-id"),
            ] {
                assert!(
                    actual["provider_replies"][provider]["grants"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["id"] == id),
                    "{id}"
                );
            }
        }
        if matches!(
            name,
            "served-list-malformed" | "served-list-replies-malformed"
        ) {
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
    let gmail = new["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|module| module["module"] == "plexus")
        .unwrap()["grants"]
        .as_array()
        .unwrap();
    let first = gmail.iter().find(|row| row["id"] == "gmail-exact").unwrap();
    let second = gmail
        .iter()
        .find(|row| row["id"] == "gmail-exact-other-connection")
        .unwrap();
    assert_eq!(first["email_scope"]["connection_id"], "connection-1");
    assert_eq!(second["email_scope"]["connection_id"], "connection-2");
    let mut comparable = second.clone();
    comparable["id"] = first["id"].clone();
    comparable["email_scope"]["connection_id"] = first["email_scope"]["connection_id"].clone();
    assert_eq!(&comparable, first);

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
    let replies_word_only = email::list(
        &handler,
        json!({"clientFeatures":["email-scope","email-scope-replies"],"since_version":new["version"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        replies_word_only,
        json!({"version":new["version"],"unchanged":true}),
        "the replies feature does not change other recipient kinds"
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

#[tokio::test]
async fn reply_rules_require_both_reader_features() {
    let rows = email::reply_rows();
    let handler = email::handler(rows.clone());
    let full = email::list(&handler, email::replies_opted_in())
        .await
        .unwrap();
    for module in full["modules"].as_array().unwrap() {
        assert_eq!(
            module["grants"],
            json!(rows[module["module"].as_str().unwrap()])
        );
    }

    let email_only = email::list(&handler, email::opted_in()).await.unwrap();
    let legacy = email::list(&handler, json!({})).await.unwrap();
    assert_eq!(email_only, legacy);
    assert_ne!(full["version"], legacy["version"]);
    for module in legacy["modules"].as_array().unwrap() {
        for row in module["grants"].as_array().unwrap() {
            assert!(row.get("email_scope").is_none(), "{}", row["id"]);
        }
    }
    let replies_only = email::list(&handler, json!({"clientFeatures":["email-scope-replies"]}))
        .await
        .unwrap();
    assert_eq!(replies_only, legacy);
    let unchanged = email::list(
        &handler,
        json!({"clientFeatures":["email-scope","email-scope-replies"],
            "since_version":full["version"]}),
    )
    .await
    .unwrap();
    assert_eq!(
        unchanged,
        json!({"version":full["version"],"unchanged":true})
    );
}
