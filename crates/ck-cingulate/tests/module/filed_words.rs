//! Questions as other modules file them, with the facts of their texts.

use std::collections::BTreeMap;

use super::*;

const SPENDING: [&str; 15] = [
    include_str!("../fixtures/service-spending-words-v2/fleet.json"),
    include_str!("../fixtures/service-spending-words-v2/fonso.json"),
    include_str!("../fixtures/service-spending-words-v2/project.json"),
    include_str!("../fixtures/service-spending-words-v2/remaining.json"),
    include_str!("../fixtures/service-spending-words-v2/restored-run.json"),
    include_str!("../fixtures/service-spending-words-v2/run-once.json"),
    include_str!("../fixtures/service-spending-words-v2/run-over.json"),
    include_str!("../fixtures/service-spending-words-v2/run-remaining.json"),
    include_str!("../fixtures/service-spending-words-v2/run-step-over-total.json"),
    include_str!("../fixtures/service-spending-words-v2/search.json"),
    include_str!("../fixtures/service-spending-words-v2/several-limits.json"),
    include_str!("../fixtures/service-spending-words-v2/sign-in.json"),
    include_str!("../fixtures/service-spending-words-v2/unpriced-increase.json"),
    include_str!("../fixtures/service-spending-words-v2/unpriced.json"),
    include_str!("../fixtures/service-spending-words-v2/used-up.json"),
];

const MEDIA: [&str; 7] = [
    include_str!("../fixtures/service-media-words-v1/allowances.json"),
    include_str!("../fixtures/service-media-words-v1/image.json"),
    include_str!("../fixtures/service-media-words-v1/limit.json"),
    include_str!("../fixtures/service-media-words-v1/music.json"),
    include_str!("../fixtures/service-media-words-v1/speech.json"),
    include_str!("../fixtures/service-media-words-v1/transcription.json"),
    include_str!("../fixtures/service-media-words-v1/video.json"),
];

/// Each filing with the facts of its texts, and the same one without them.
const REGISTRY: [(&str, &str); 6] = [
    (
        include_str!("../fixtures/service-registry-words-v1/cards/catalog-install-picks.json"),
        include_str!("../fixtures/service-registry-words-v1/cards/catalog-install-legacy.json"),
    ),
    (
        include_str!("../fixtures/service-registry-words-v1/cards/create-workspace.json"),
        include_str!("../fixtures/service-registry-words-v1/cards/create-workspace-legacy.json"),
    ),
    (
        include_str!("../fixtures/service-registry-words-v1/cards/register-project.json"),
        include_str!("../fixtures/service-registry-words-v1/cards/register-project-legacy.json"),
    ),
    (
        include_str!(
            "../fixtures/service-registry-words-v1/cards/register-project-approve-folder.json"
        ),
        include_str!(
            "../fixtures/service-registry-words-v1/cards/register-project-approve-folder-legacy.json"
        ),
    ),
    (
        include_str!("../fixtures/service-registry-words-v1/cards/register-project-check.json"),
        include_str!(
            "../fixtures/service-registry-words-v1/cards/register-project-check-legacy.json"
        ),
    ),
    (
        include_str!(
            "../fixtures/service-registry-words-v1/cards/register-project-check-approve-folder.json"
        ),
        include_str!(
            "../fixtures/service-registry-words-v1/cards/register-project-check-approve-folder-legacy.json"
        ),
    ),
];

/// A filing that Fonsos and Projects sends for a Fonso's call.
fn registry(recorded: &str) -> (Stamp, Value) {
    let recorded: Value = serde_json::from_str(recorded).unwrap();
    assert_eq!(recorded["method"], "consent.request");
    let filer = Stamp {
        carried_agent_id: "agent_0000000000000001".into(),
        ..stamp("reserved:entorhinal")
    };
    (filer, recorded["params"].clone())
}

/// An app that shows everything on these cards, but can't sign a permission.
const FEATURES: [&str; 3] = [
    "transient-preview",
    "transient-preview-once",
    "option-presence",
];

/// The filed words as that app gets them: a choice that would count on all computers after
/// a signature has the name and the facts of the one for this computer.
fn for_this_computer(filing: &Value) -> Value {
    let mut words = filing["words"].clone();
    for option in words["options"].as_object_mut().unwrap().values_mut() {
        if let Some(label) = option.as_object_mut().unwrap().remove("local_label") {
            option["label"] = label;
        }
    }
    words
}

/// Each filing with the module that sends it.
fn filings() -> Vec<(Stamp, Value)> {
    let module = |id| flow_card_requester(id, false);
    let spending = SPENDING.into_iter().map(|recorded| {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        assert_eq!(recorded["method"], "consent.request");
        (module("astrocyte"), recorded["params"].clone())
    });
    let media = MEDIA.into_iter().map(|filing| {
        let filing: Value = serde_json::from_str(filing).unwrap();
        (module("astrocyte"), filing)
    });
    let returned: Vec<Value> = serde_json::from_str(include_str!(
        "../fixtures/service-returned-computer-words-v1/cases.json"
    ))
    .unwrap();
    let returned = returned
        .iter()
        .filter_map(|case| case.get("request"))
        .filter(|filing| filing.get("words").is_some())
        .map(|filing| (module("callosum"), filing.clone()));
    let plugins: BTreeMap<String, Value> = serde_json::from_str(include_str!(
        "../fixtures/service-connections-words-v1/filings.json"
    ))
    .unwrap();
    let plugins = plugins.into_values().map(|filing| {
        // A question about more access is the module's own; the others come from a Fonso's call.
        let filer = if filing.get("sign_in").is_some() {
            module("plexus")
        } else {
            plexus()
        };
        (filer, filing)
    });
    let kinds = registry(include_str!(
        "../fixtures/service-registry-words-v1/cards/catalog-install-multiple-kinds.json"
    ));
    let all: Vec<_> = spending
        .chain(media)
        .chain(returned)
        .chain(plugins)
        .chain(REGISTRY.map(|(with_words, _)| registry(with_words)))
        .chain([kinds])
        .collect();
    assert_eq!(all.len(), 50);
    all
}

#[tokio::test]
async fn apps_get_the_filed_words_and_the_module_reads_its_card_without_them() {
    let f = Fixture::open(None).await;
    for (module, filing) in filings() {
        let id = f.request(&module, filing.clone()).await;
        let card = ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId": id, "clientFeatures": FEATURES}),
        )
        .await;
        assert_eq!(
            card["words"],
            for_this_computer(&filing),
            "{}",
            filing["dedup_key"]
        );

        let read = |params: Value| ok(&f.handler, &module, "consent.get", params);
        let by_id = read(json!({"elicitation_id": id})).await;
        assert!(by_id.get("words").is_none());
        assert_eq!(by_id["kind"], "consent");
        assert_eq!(by_id["requester_ref"], filing["requester_ref"]);
        let by_key = read(json!({"dedup_key": filing["dedup_key"]})).await;
        assert_eq!(by_key, by_id);
    }
}

#[tokio::test]
async fn after_a_lost_reply_the_same_filing_finds_its_card_and_english_only_makes_a_new_one() {
    let f = Fixture::open(None).await;
    for (module, filing) in filings() {
        let id = f.request(&module, filing.clone()).await;
        assert_eq!(f.request(&module, filing.clone()).await, id);

        let mut english = filing.clone();
        english.as_object_mut().unwrap().remove("words");
        let new = f.request(&module, english).await;
        assert_ne!(new, id);
        let read = |params: Value| ok(&f.handler, &module, "consent.get", params);
        assert_eq!(
            read(json!({"elicitation_id": id})).await["state"],
            "withdrawn"
        );
        let open = read(json!({"dedup_key": filing["dedup_key"]})).await;
        assert_eq!(open["elicitation_id"], new);
        assert_eq!(open["state"], "pending");
    }
}

#[tokio::test]
async fn a_media_question_without_facts_is_served_in_english_as_filed() {
    let f = Fixture::open(None).await;
    let filing: Value = serde_json::from_str(include_str!(
        "../fixtures/service-media-words-v1/image-legacy.json"
    ))
    .unwrap();
    let id = f
        .request(&flow_card_requester("astrocyte", false), filing.clone())
        .await;
    let card = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId": id, "clientFeatures": FEATURES}),
    )
    .await;
    assert!(card.get("words").is_none());
    for text in ["title", "prompt", "facts"] {
        assert_eq!(card[text], filing[text], "{text}");
    }
}

/// Fonsos and Projects files a refused question again without the facts of its texts. An
/// older Approvals gets only that form, so its English has to say the same.
#[tokio::test]
async fn the_english_of_a_registry_question_is_the_same_with_and_without_its_facts() {
    for (with_words, without) in REGISTRY {
        let f = Fixture::open(None).await;
        let (module, mut filing) = registry(with_words);
        let (_, english) = registry(without);
        filing.as_object_mut().unwrap().remove("words").unwrap();
        assert_eq!(filing, english);
        let id = f.request(&module, english.clone()).await;
        let card = ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId": id, "clientFeatures": FEATURES}),
        )
        .await;
        assert!(card.get("words").is_none());
        for text in ["title", "prompt"] {
            assert_eq!(card[text], english[text], "{text}");
        }
    }
}
