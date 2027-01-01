use crate::{linked_rows::*, served_permissions::Answer, whole_corpus};
use serde_json::{json, Value};

#[tokio::test]
async fn linked_row_samples_replay_byte_for_byte() {
    whole_corpus::check(&corpus(), generate().await);
}

#[tokio::test]
async fn proven_links_stay_live_and_in_last_read() {
    let rows = rows(false);
    let mut provider = provider(&rows).durable();
    let fixture = open(provider.clone()).await;
    let live = list(&fixture, json!({})).await;
    assert_eq!(live["modules"][0]["grants"], json!(rows));
    provider.ready = false;
    fixture.handler.set_permissions_runtime(std::sync::Arc::new(
        crate::served_permissions::Runtime::new(vec![provider]),
    ));
    let last = list(&fixture, json!({"clientFeatures":[LAST_READ]})).await;
    assert_eq!(last["modules"][0]["last_read"]["grants"], json!(rows));
}

async fn drops_only_the_link(case: LinkCase) {
    let sample = list_case(case).await;
    let mut expected = sample["provider_rows"].as_array().unwrap().clone();
    if matches!(case, LinkCase::AgentFiltered) {
        expected.retain(|row| row["agent_id"] == AGENT);
    }
    if matches!(case, LinkCase::Chain) {
        expected[0].as_object_mut().unwrap().remove("ends_with_row");
    }
    let row = expected
        .iter_mut()
        .find(|row| row["id"] == REPOS[0])
        .unwrap();
    assert!(row
        .as_object_mut()
        .unwrap()
        .remove("ends_with_row")
        .is_some());
    assert_eq!(sample["reply"]["modules"][0]["grants"], json!(expected));
}

macro_rules! dropped_link_tests {
    ($($name:ident: $case:ident),+ $(,)?) => {$(
        #[tokio::test]
        async fn $name() {
            drops_only_the_link(LinkCase::$case).await;
        }
    )+};
}

dropped_link_tests! {
    link_to_a_missing_row_is_removed: Missing,
    link_to_an_agent_filtered_row_is_removed: AgentFiltered,
    link_to_a_repeated_id_is_removed: Duplicate,
    link_to_another_holder_is_removed: OtherHolder,
    link_to_a_denial_is_removed: Denial,
    link_on_a_denial_is_removed: DependentDenial,
    link_to_the_same_row_is_removed: Itself,
    link_to_a_row_with_its_own_link_is_removed_even_when_that_link_is_invalid: Chain,
    link_that_is_not_a_string_is_removed: NotString,
}

#[tokio::test]
async fn last_read_checks_links_after_agent_filtering() {
    let (rows, mut filter) = LinkCase::AgentFiltered.input();
    let mut provider = provider(&rows).durable();
    let fixture = open(provider.clone()).await;
    let live = list(&fixture, json!({})).await;
    assert_eq!(live["modules"][0]["grants"], json!(rows));
    provider.ready = false;
    fixture.handler.set_permissions_runtime(std::sync::Arc::new(
        crate::served_permissions::Runtime::new(vec![provider]),
    ));
    filter["clientFeatures"] = json!([LAST_READ]);
    let reply = list(&fixture, filter).await;
    let mut expected = rows[1].clone();
    expected.as_object_mut().unwrap().remove("ends_with_row");
    assert_eq!(
        reply["modules"][0]["last_read"]["grants"],
        json!([expected])
    );
}

#[tokio::test]
async fn a_row_in_another_module_cannot_prove_the_link() {
    use crate::served_permissions::{DurableFixture, Provider, Runtime};
    let rows = rows(false);
    let mut named = rows[0].clone();
    named["module"] = json!("orchard-connect");
    let runtime = Runtime::new(vec![
        provider(&rows[1..2]),
        Provider::new("orchard-connect", json!([named])),
    ]);
    let fixture = DurableFixture::open(std::sync::Arc::new(runtime), false).await;
    let reply = list(&fixture, json!({})).await;
    let mut dependent = rows[1].clone();
    dependent.as_object_mut().unwrap().remove("ends_with_row");
    assert_eq!(reply["modules"][0]["grants"], json!([named]));
    assert_eq!(reply["modules"][1]["grants"], json!([dependent]));
}

fn without_metadata(mut row: Value) -> Value {
    let fields = row.as_object_mut().unwrap();
    fields.remove("service");
    fields.remove("plugin");
    row
}

async fn metadata(service: Option<Value>, plugin: Option<Value>) -> (Value, Value) {
    let mut row = row(BOT, "Use the Wren bot", false);
    row = without_metadata(row);
    if let Some(service) = service {
        row["service"] = service;
    }
    if let Some(plugin) = plugin {
        row["plugin"] = plugin;
    }
    let fixture = open(provider(&[row.clone()])).await;
    let reply = list(&fixture, json!({})).await;
    let served = &reply["modules"][0]["grants"];
    assert_eq!(served.as_array().unwrap().len(), 1);
    (row, served[0].clone())
}

#[tokio::test]
async fn valid_service_and_valid_plugin_are_each_kept_unchanged() {
    for (service, plugin) in [
        (Some(json!("a")), None),
        (Some(json!("a-0".repeat(21) + "z")), None),
        (None, Some(json!({"id":"a"}))),
        (
            None,
            Some(json!({"id":"publisher.plugin","name":"Branche 🍃","picture":"example"})),
        ),
        (
            None,
            Some(json!({"id":"x".repeat(214),"name":"é".repeat(64)})),
        ),
    ] {
        let (original, served) = metadata(service, plugin).await;
        assert_eq!(served, original);
    }
}

#[tokio::test]
async fn invalid_service_is_removed_but_the_row_is_not_changed() {
    for service in [
        json!(null),
        json!(7),
        json!(""),
        json!("A"),
        json!("a_b"),
        json!("a".repeat(65)),
    ] {
        let (original, served) = metadata(Some(service), None).await;
        assert_eq!(served, without_metadata(original));
    }
}

#[tokio::test]
async fn invalid_plugin_is_removed_but_the_row_is_not_changed() {
    for plugin in [
        json!("publisher.plugin"),
        json!({}),
        json!({"id":7}),
        json!({"id":""}),
        json!({"id":"a b"}),
        json!({"id":"é"}),
        json!({"id":"x".repeat(215)}),
        json!({"id":"a","name":null}),
        json!({"id":"a","name":""}),
        json!({"id":"a","name":"x".repeat(65)}),
        json!({"id":"a","name":"a\u{202e}b"}),
        json!({"id":"a","name":"a\nb"}),
    ] {
        let (original, served) = metadata(None, Some(plugin)).await;
        assert_eq!(served, without_metadata(original));
    }
}

#[tokio::test]
async fn both_service_and_plugin_are_removed_if_both_are_present() {
    for service in [json!("forgehub"), Value::Null] {
        let (original, served) = metadata(Some(service), Some(json!({"id":"p.plugin"}))).await;
        assert_eq!(served, without_metadata(original));
    }
}

async fn removal(answer: Answer, durable: bool, batch: bool) -> (Value, Value) {
    let mut provider = provider(&rows(true));
    if durable {
        provider = provider.durable();
    }
    provider.revoke = answer;
    let fixture = open(provider).await;
    let request = if batch {
        targets("this_computer", target())
    } else {
        target()
    };
    let reply = revoke(&fixture, request).await;
    let reply = if batch {
        reply["results"][0].clone()
    } else {
        reply
    };
    (reply, history(&fixture).await)
}

#[tokio::test]
async fn revoked_and_stopping_serve_ended_in_single_and_target_results() {
    for batch in [false, true] {
        for (stopping, expected) in [(false, "revoked"), (true, "stopping")] {
            let answer = Answer::Reply(json!({"outcome":"revoked","stopping":stopping,
                "message":"The bot has been disconnected.","ended":[REPOS[2],REPOS[0]]}));
            let (reply, history) = removal(answer, false, batch).await;
            assert_eq!(reply["outcome"], expected);
            assert_eq!(reply["message"], "The bot has been disconnected.");
            assert_eq!(reply["ended"], json!([REPOS[2], REPOS[0]]));
            assert_eq!(history["entries"].as_array().unwrap().len(), 1);
            assert_eq!(
                history["entries"][0]["details"][2]["value"],
                "Write to Cedar"
            );
            assert_eq!(history["entries"][0]["details"][3]["value"], "Read Alder");
        }
    }
}

#[tokio::test]
async fn not_found_save_unconfirmed_refused_and_pending_do_not_serve_ended() {
    for (outcome, durable, expected) in [
        ("not_found", false, "already_gone"),
        ("save_unconfirmed", true, "pending"),
        ("refused", true, "pending"),
        ("pending", true, "pending"),
    ] {
        let answer =
            Answer::Reply(json!({"outcome":outcome,"ended":REPOS,"message":"Still stopping."}));
        let (reply, history) = removal(answer, durable, false).await;
        assert_eq!(reply["outcome"], expected);
        assert!(reply.get("ended").is_none());
        assert!(!history.to_string().contains("and 3 more"));
    }
    for (answer, durable, expected) in [
        (Answer::Refused("not_allowed"), false, "refused"),
        (Answer::Lost, true, "pending"),
    ] {
        let (reply, _) = removal(answer, durable, false).await;
        assert_eq!(reply["outcome"], expected);
        assert!(reply.get("ended").is_none());
    }
}

#[tokio::test]
async fn removal_on_all_computers_remains_pending_without_ended() {
    let mut rows = rows(false);
    let record = "a".repeat(32);
    let key = "computer|connection:example|*";
    rows[0]["fleet"] = json!({"grant_id":record,"record_digest":"b".repeat(64),
        "row_key":key,"computers":["1".repeat(32),"2".repeat(32)]});
    let mut provider = provider(&rows).durable();
    provider.capabilities.push("grant-revoke-fleet/v1".into());
    provider.revoke = Answer::Reply(json!({"outcome":"revoked","ended":REPOS}));
    let fixture = open(provider).await;
    let mut target = target();
    target["grant_id"] = json!(record);
    let reply = revoke(&fixture, targets("all_computers", target)).await;
    assert_eq!(reply["results"][0]["outcome"], "pending");
    assert!(reply["results"][0].get("ended").is_none());
    let history = history(&fixture).await;
    assert_eq!(
        history["entries"][0]["summary"],
        "Revoked · Use the Wren bot"
    );
}

#[tokio::test]
async fn unknown_ended_ids_are_left_out_including_when_none_remain() {
    for (claimed, known) in [
        (
            json!(["unseen", REPOS[1], "missing"]),
            Some(json!([REPOS[1]])),
        ),
        (json!(["unseen"]), None),
    ] {
        let (reply, history) = removal(
            Answer::Reply(json!({"outcome":"revoked","ended":claimed})),
            false,
            false,
        )
        .await;
        assert_eq!(reply["outcome"], "revoked");
        assert_eq!(reply.get("ended"), known.as_ref());
        let details = history["entries"][0]["details"].as_array().unwrap();
        assert_eq!(details[1]["value"], "Use the Wren bot");
        let next = if known.is_some() {
            "Open issues in Birch"
        } else {
            "Ridge Vault"
        };
        assert_eq!(details[2]["value"], next);
    }
}

#[tokio::test]
async fn a_broken_ended_list_is_dropped_as_a_whole() {
    let (_, plain) = removal(Answer::Reply(json!({"outcome":"revoked"})), false, false).await;
    for invalid in [
        json!([REPOS[0], BOT]),
        json!([REPOS[0], "unseen", "unseen"]),
        json!([]),
        json!((0..101)
            .map(|i| if i == 0 {
                REPOS[0].to_owned()
            } else {
                format!("extra-{i}")
            })
            .collect::<Vec<_>>()),
        json!([REPOS[0], 7]),
        json!(REPOS[0]),
    ] {
        let (reply, history) = removal(
            Answer::Reply(json!({"outcome":"revoked","ended":invalid})),
            false,
            false,
        )
        .await;
        assert_eq!(reply, json!({"outcome":"revoked"}));
        assert_eq!(
            serde_json::to_vec(&history).unwrap(),
            serde_json::to_vec(&plain).unwrap()
        );
    }
}

#[tokio::test]
async fn target_also_listed_in_ended_is_not_filtered_out() {
    use crate::served_permissions::{DurableFixture, Runtime};
    use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime};
    struct TwoRemovals(Runtime);
    #[async_trait::async_trait]
    impl PermissionsRuntime for TwoRemovals {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            self.0.catalog().await
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            if method == "permissions.revoke" {
                return Ok(if params["id"] == BOT {
                    json!({"outcome":"revoked","ended":[REPOS[0]]})
                } else {
                    json!({"outcome":"not_found"})
                });
            }
            self.0.call(module, method, params).await
        }
    }
    let runtime = TwoRemovals(Runtime::new(vec![provider(&rows(false))]));
    let fixture = DurableFixture::open(std::sync::Arc::new(runtime), false).await;
    let request =
        json!({"scope":"this_computer","targets":[target(),{"module":VAULT,"id":REPOS[0]}]});
    let result = revoke(&fixture, request).await;
    assert_eq!(result["results"][0]["ended"], json!([REPOS[0]]));
    assert_eq!(result["results"][1]["outcome"], "already_gone");
    assert!(result["results"][1].get("ended").is_none());
    assert_eq!(
        history(&fixture).await["entries"].as_array().unwrap().len(),
        1
    );
}

#[tokio::test]
async fn a_successful_revoke_without_a_live_pressed_row_has_no_ended() {
    // Without a list, a removal by `targets` stops before it asks the module.
    for (read_failed, batch) in [(false, false), (true, false), (false, true)] {
        let rows = rows(false);
        let mut provider = provider(&rows[1..]);
        if read_failed {
            provider.list = Answer::Lost;
        }
        provider.revoke = Answer::Reply(json!({"outcome":"revoked","ended":REPOS}));
        let fixture = open(provider).await;
        let result = if batch {
            let reply = revoke(&fixture, targets("this_computer", target())).await;
            reply["results"][0].clone()
        } else {
            revoke(&fixture, target()).await
        };
        assert_eq!(result["outcome"], "revoked", "{result}");
        assert!(result.get("ended").is_none(), "{result}");
        assert_eq!(
            history(&fixture).await["entries"].as_array().unwrap().len(),
            1
        );
    }
}

#[tokio::test]
async fn ended_does_not_invalidate_other_rows_in_last_read() {
    let rows = rows(false);
    let mut provider = provider(&rows).durable();
    provider.revoke = Answer::Reply(json!({"outcome":"revoked","ended":REPOS}));
    let fixture = open(provider.clone()).await;
    assert_eq!(revoke(&fixture, target()).await["ended"], json!(REPOS));
    provider.ready = false;
    fixture.handler.set_permissions_runtime(std::sync::Arc::new(
        crate::served_permissions::Runtime::new(vec![provider]),
    ));
    let reply = list(&fixture, json!({"clientFeatures":[LAST_READ]})).await;
    let mut expected = rows[1..].to_vec();
    for row in &mut expected {
        row.as_object_mut().unwrap().remove("ends_with_row");
    }
    assert_eq!(reply["modules"][0]["last_read"]["grants"], json!(expected));
}

#[tokio::test]
async fn history_groups_one_and_three_ended_rows_in_order_with_or_without_words() {
    for count in [1, 3] {
        for words in [false, true] {
            let rows = rows(words);
            let mut provider = provider(&rows);
            provider.revoke = Answer::Reply(json!({"outcome":"revoked","ended":&REPOS[..count]}));
            let fixture = open(provider).await;
            revoke(&fixture, target()).await;
            let history = history(&fixture).await;
            let entries = history["entries"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            let entry = &entries[0];
            assert_eq!(
                entry["summary"],
                format!("Revoked · Use the Wren bot · and {count} more")
            );
            let details = entry["details"].as_array().unwrap();
            assert_eq!(details.len(), count + 4);
            assert_eq!(details[0], json!({"label":"About","value":"Wren bot"}));
            let details = &details[1..];
            for (detail, row) in details.iter().zip(&rows[..=count]) {
                assert_eq!(
                    detail,
                    &json!({"label":"Permission","value":row["scope_label"]})
                );
            }
            assert_eq!(
                details[count + 1],
                json!({"label":"Kept by","value":"Ridge Vault"})
            );
            assert_eq!(
                details[count + 2],
                json!({"label":"Revoked on","value":"This computer"})
            );
            assert_eq!(entry.get("words").is_some(), words, "{entry}");
            if words {
                let translated = entry["words"]["details"].as_array().unwrap();
                for (detail, id) in translated[1..=count + 1]
                    .iter()
                    .zip([BOT].into_iter().chain(REPOS))
                {
                    assert_eq!(
                        detail["value"],
                        json!({"module":VAULT,"code":id.replace('-', "_")})
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn history_counts_overflowing_rows_and_keeps_context_with_or_without_words() {
    for words in [false, true] {
        let ids: Vec<_> = (0..100).map(|i| format!("repo-{i:03}")).collect();
        let mut rows = vec![row(BOT, "Use the Wren bot", words)];
        rows.extend(
            ids.iter()
                .map(|id| row(id, &format!("{id} {}", "x".repeat(216)), words)),
        );
        let mut provider = provider(&rows);
        provider.revoke = Answer::Reply(json!({"outcome":"revoked","ended":ids}));
        let fixture = open(provider).await;
        assert_eq!(revoke(&fixture, target()).await["ended"], json!(ids));
        let history = history(&fixture).await;
        assert_eq!(history["entries"].as_array().unwrap().len(), 1);
        let entry = &history["entries"][0];
        assert_eq!(
            entry["summary"],
            "Revoked · Use the Wren bot · and 100 more"
        );
        assert_eq!(entry["shortened"], true);
        assert!(entry.get("words").is_none());
        let details = entry["details"].as_array().unwrap();
        assert_eq!(details[0], json!({"label":"About","value":"Wren bot"}));
        let details = &details[1..];
        let listed = details.len() - 3;
        assert!(listed > 1 && listed < rows.len());
        assert_eq!(details[0]["value"], "Use the Wren bot");
        for (detail, id) in details[1..listed].iter().zip(&ids) {
            assert!(detail["value"].as_str().unwrap().starts_with(id));
        }
        assert_eq!(
            details[listed]["value"],
            format!("and {} more", rows.len() - listed)
        );
        assert_eq!(details[listed + 1]["value"], "Ridge Vault");
        assert_eq!(details[listed + 2]["value"], "This computer");
    }
}

#[tokio::test]
async fn without_ended_the_stored_entry_is_the_ordinary_removal_byte_for_byte() {
    let rows = rows(true);
    let fixture = open(provider(&rows)).await;
    assert_eq!(
        revoke(&fixture, target()).await,
        json!({"outcome":"revoked"})
    );
    let actual: String = fixture
        .sql()
        .query_row("SELECT entry_json FROM answer_history", [], |row| {
            row.get(0)
        })
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let descriptor = cingulate_store::storage_descriptor(None, dir.path().to_str().unwrap());
    let cingulate_store::StorageBackend::Sqlite { path } = &descriptor.backend else {
        panic!("expected a scratch SQLite store");
    };
    let now = crate::served_permissions::NOW_MS;
    let (store, _) = cingulate_store::ConsentStore::open_with_number_floor(
        &descriptor,
        now,
        std::sync::Arc::new(|| 0),
    )
    .unwrap();
    store
        .record_removed_permission(
            cingulate_store::HistoryPermission {
                exception: None,
                row: Some(&rows[0]),
                module: "Ridge Vault",
                module_id: VAULT,
                all_computers: false,
            },
            cingulate_store::HistoryPerson {
                surface: None,
                device: Some(DEVICE),
                place: None,
                verified: false,
            },
            now,
        )
        .unwrap();
    let expected: String = rusqlite::Connection::open(path)
        .unwrap()
        .query_row("SELECT entry_json FROM answer_history", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(actual.as_bytes(), expected.as_bytes());
}

#[test]
fn manifest_announces_linked_rows() {
    let capabilities = ck_cingulate::manifest().capabilities.unwrap();
    assert!(capabilities
        .provides
        .iter()
        .any(|name| name == "permissions-linked-rows/v1"));
}
