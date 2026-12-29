use std::{collections::BTreeMap, fs};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{
    recovery_transfer::*,
    support::{corpus, vector, Fixture},
    watch_pending::Watch,
};

pub const CORPUS: &str = "vault-recovery-transfer-served-v1";
pub const OWNER_CORPUS: &str = "vault-recovery-transfer-owner-v1";

#[derive(Default)]
struct Tape(Vec<Value>);

impl Tape {
    async fn call(
        &mut self,
        f: &Fixture,
        name: &str,
        stamp: &Stamp,
        method: &str,
        params: Value,
    ) -> Value {
        let reply = raw(f, stamp, method, params.clone()).await;
        self.0
            .push(json!({"case":name,"request":{"method":method,"params":params},"reply":reply}));
        reply
    }

    async fn item(&mut self, name: &str, watch: &mut Watch) {
        self.0
            .push(json!({"case":name,"item":watch.next_value().await}));
    }

    fn notice(&mut self, f: &Fixture) {
        self.0
            .push(json!({"case":"ring-to-agent-coordination","notice":f.queued_notices()[0]}));
    }
}

async fn winner_reads(tape: &mut Tape, f: &Fixture, id: &str) {
    for (name, reader) in [
        ("phone-winner-read", phone()),
        ("local-winner-read", local()),
    ] {
        tape.call(f, name, &reader, "consent.get", get(id, &FEATURES))
            .await;
    }
    for (name, method, params) in [
        (
            "vault-winner-get",
            "consent.get",
            json!({"elicitation_id":id}),
        ),
        (
            "vault-winner-await",
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        ),
        ("vault-winner-feed", "consent.answers", json!({"since":0})),
        (
            "vault-winner-all-scopes-feed",
            "consent.answers",
            json!({"since":0,"all_scopes":true}),
        ),
    ] {
        tape.call(f, name, &vault(), method, params).await;
    }
}

async fn phone_wins() -> Tape {
    let f = fixture().await;
    let mut tape = Tape::default();
    let mut mobile = Watch::open(&f.handler, &phone(), json!({"clientFeatures":FEATURES}));
    let mut desktop = Watch::open(&f.handler, &local(), json!({"clientFeatures":FEATURES}));
    tape.0.push(json!({"case":"open-watch-on-both-routes","request":{"method":"consent.watch_pending","params":{"clientFeatures":FEATURES}}}));
    tape.item("initial-phone-watch", &mut mobile).await;
    tape.item("initial-local-watch", &mut desktop).await;
    let filing = filing(0, &[PHONE], true);
    let created = tape
        .call(
            &f,
            "file-on-the-vault-route",
            &vault(),
            "consent.request",
            filing.clone(),
        )
        .await;
    let id = created["result"]["elicitation_id"].as_str().unwrap();
    tape.call(
        &f,
        "file-again-with-same-body",
        &vault(),
        "consent.request",
        filing.clone(),
    )
    .await;
    let mut changed = filing;
    changed["vault_recovery_transfer"]["local_desktop"] = json!(false);
    tape.call(
        &f,
        "file-again-with-a-different-body",
        &vault(),
        "consent.request",
        changed,
    )
    .await;
    tape.notice(&f);
    tape.item("phone-watch-new-card", &mut mobile).await;
    tape.item("local-watch-new-card", &mut desktop).await;
    for (list, get_case, reader) in [
        ("phone-list", "phone-get", phone()),
        ("local-list", "local-get", local()),
    ] {
        tape.call(
            &f,
            list,
            &reader,
            "consent.list_pending",
            json!({"clientFeatures":FEATURES}),
        )
        .await;
        tape.call(&f, get_case, &reader, "consent.get", get(id, &FEATURES))
            .await;
    }
    f.clock.set(NOW + 1000);
    tape.call(
        &f,
        "phone-get-later",
        &phone(),
        "consent.get",
        get(id, &FEATURES),
    )
    .await;
    tape.call(
        &f,
        "vault-asks-about-both-apps",
        &vault(),
        "consent.app_features",
        json!({"features":FEATURES,"devices":[PHONE],"local_desktop":true}),
    )
    .await;
    let yes = signed(id, 0);
    tape.call(
        &f,
        "phone-allow-wins",
        &phone(),
        "consent.answer",
        yes.clone(),
    )
    .await;
    tape.item("phone-watch-answer", &mut mobile).await;
    tape.item("local-watch-answer", &mut desktop).await;
    tape.call(
        &f,
        "local-answer-loses",
        &local(),
        "consent.answer",
        answer(id, "decline", &FEATURES),
    )
    .await;
    winner_reads(&mut tape, &f, id).await;
    tape.call(
        &f,
        "eligible-phone-history",
        &phone(),
        "consent.history",
        json!({"clientFeatures":FEATURES}),
    )
    .await;
    f.clock.set(END + 1);
    tape.call(
        &f,
        "phone-replays-exact-answer-after-deadline",
        &phone(),
        "consent.answer",
        yes,
    )
    .await;
    for watch in [mobile, desktop] {
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    }
    tape
}

async fn local_wins() -> Tape {
    let f = fixture().await;
    let mut tape = Tape::default();
    let created = tape
        .call(
            &f,
            "file-with-matching-id-suffixes",
            &vault(),
            "consent.request",
            filing(1, &[PHONE], true),
        )
        .await;
    let id = created["result"]["elicitation_id"].as_str().unwrap();
    f.clock.set(END - 1);
    tape.call(
        &f,
        "get-pending-with-both-full-fingerprints",
        &local(),
        "consent.get",
        get(id, &FEATURES),
    )
    .await;
    let yes = signed(id, 1);
    tape.call(
        &f,
        "local-allow-wins",
        &local(),
        "consent.answer",
        yes.clone(),
    )
    .await;
    winner_reads(&mut tape, &f, id).await;
    tape.call(
        &f,
        "local-replays-exact-answer",
        &local(),
        "consent.answer",
        yes,
    )
    .await;
    tape
}

async fn close_without_release() -> Tape {
    let f = fixture().await;
    let mut tape = Tape::default();
    let id = file(&f, filing(0, &[PHONE], false)).await;
    let rejected = vector(STATEMENTS, "refusals.json");
    for case in rejected["cases"]["envelopes"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut bad = signed(&id, 0);
        bad["envelope_b64url"] = case["envelope_b64url"].clone();
        tape.call(&f, name, &phone(), "consent.answer", bad).await;
        tape.call(
            &f,
            &format!("still-open-after-{name}"),
            &phone(),
            "consent.get",
            get(&id, &FEATURES),
        )
        .await;
    }
    tape.call(
        &f,
        "unsigned-phone-decline",
        &phone(),
        "consent.answer",
        answer(&id, "decline", &FEATURES),
    )
    .await;
    tape.call(
        &f,
        "phone-allow-not-recorded-after-decline",
        &phone(),
        "consent.answer",
        signed(&id, 0),
    )
    .await;
    tape.call(
        &f,
        "phone-read-after-decline",
        &phone(),
        "consent.get",
        get(&id, &FEATURES),
    )
    .await;
    tape.call(
        &f,
        "vault-get-after-decline",
        &vault(),
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;

    for withdrawn in [true, false] {
        let f = fixture().await;
        let id = file(&f, filing(0, &[PHONE], true)).await;
        if withdrawn {
            tape.call(
                &f,
                "withdraw",
                &vault(),
                "consent.withdraw",
                json!({"elicitation_id":id}),
            )
            .await;
        } else {
            f.clock.set(END);
            f.handler.timer_tick().await.unwrap();
        }
        let stage = if withdrawn { "withdrawn" } else { "expired" };
        tape.call(
            &f,
            &format!("late-answer-after-{stage}"),
            &phone(),
            "consent.answer",
            signed(&id, 0),
        )
        .await;
        tape.call(
            &f,
            &format!("phone-get-{stage}"),
            &phone(),
            "consent.get",
            get(&id, &FEATURES),
        )
        .await;
    }
    tape
}

async fn hidden_case(reader: Stamp, features: &[&str]) -> Tape {
    let f = fixture().await;
    let mut tape = Tape::default();
    let watch = json!({"clientFeatures":features});
    let mut stream = Watch::open(&f.handler, &reader, watch.clone());
    tape.0.push(
        json!({"case":"open-watch","request":{"method":"consent.watch_pending","params":watch}}),
    );
    if reader.operator_surface {
        tape.item("initial-watch", &mut stream).await;
    }
    let id = file(&f, filing(0, &[PHONE], true)).await;
    tape.call(
        &f,
        "hidden-from-list",
        &reader,
        "consent.list_pending",
        json!({"clientFeatures":features}),
    )
    .await;
    tape.call(
        &f,
        "hidden-from-get",
        &reader,
        "consent.get",
        get(&id, features),
    )
    .await;
    let mut yes = signed(&id, 0);
    yes["clientFeatures"] = json!(features);
    tape.call(&f, "hidden-from-allow", &reader, "consent.answer", yes)
        .await;
    tape.call(
        &f,
        "hidden-from-decline",
        &reader,
        "consent.answer",
        answer(&id, "decline", features),
    )
    .await;
    f.ok(&phone(), "consent.answer", signed(&id, 0)).await;
    tape.call(
        &f,
        "hidden-from-history",
        &reader,
        "consent.history",
        json!({"clientFeatures":features,"limit":1}),
    )
    .await;
    if reader.operator_surface {
        stream.quiet().await;
        stream.unsubscribe();
    }
    match stream.outcome().await {
        HandlerOutcome::Streamed => tape
            .0
            .push(json!({"case":"no-watch-item-for-creation-or-answer","items":[]})),
        error => tape
            .0
            .push(json!({"case":"watch-refused","reply":error_wire(error)})),
    }
    tape
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut tapes = Vec::new();
    let mut put = |name, tape| tapes.push((name, tape));
    put("phone-wins", phone_wins().await);
    put("local-wins", local_wins().await);
    put("no-release", close_without_release().await);
    put(
        "hidden-unlisted-phone",
        hidden_case(paired("phone", OTHER, "production"), &FEATURES).await,
    );
    put(
        "hidden-paired-desktop",
        hidden_case(paired("app", PHONE, "production"), &FEATURES).await,
    );
    put(
        "hidden-simulator",
        hidden_case(paired("sim", PHONE, "production"), &FEATURES).await,
    );
    put(
        "hidden-no-served-time",
        hidden_case(phone(), &[FEATURE]).await,
    );
    corpus_files(CORPUS, tapes)
}

/// The vault files for the app on its own computer alone, loses the reply and finds
/// the card by its key, before and after the answer.
async fn lost_reply(statement: usize, answered_at: i64, choice: &str) -> Tape {
    let f = fixture().await;
    let mut tape = Tape::default();
    let body = filing(statement, &[], true);
    let find = || json!({"dedup_key":body["dedup_key"]});
    let vault = vault();
    let missing = "find-before-the-filing";
    tape.call(&f, missing, &vault, "consent.get", find()).await;
    let alone = "file-for-the-local-app-alone";
    let filed = tape
        .call(&f, alone, &vault, "consent.request", body.clone())
        .await;
    let waiting = "find-while-it-waits";
    tape.call(&f, waiting, &vault, "consent.get", find()).await;
    let id = filed["result"]["elicitation_id"].as_str().unwrap();
    f.clock.set(answered_at);
    let answer = match choice {
        "allow" => signed(id, statement),
        _ => answer(id, choice, &FEATURES),
    };
    let reply = tape
        .call(&f, "local-answer", &local(), "consent.answer", answer)
        .await;
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let answered = "find-after-the-answer";
    tape.call(&f, answered, &vault, "consent.get", find()).await;
    tape
}

pub async fn generate_owner() -> BTreeMap<String, Vec<u8>> {
    let tapes = vec![
        ("lost-reply-allowed", lost_reply(1, END - 1, "allow").await),
        (
            "lost-reply-declined",
            lost_reply(0, NOW + 1000, "decline").await,
        ),
    ];
    corpus_files(OWNER_CORPUS, tapes)
}

fn corpus_files(name: &str, tapes: Vec<(&str, Tape)>) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (file, tape) in tapes {
        let doc = json!({"tag":name,"cases":tape.0});
        let bytes = format!("{}\n", serde_json::to_string_pretty(&doc).unwrap()).into_bytes();
        assert!(files.insert(format!("{file}.json"), bytes).is_none());
    }
    files.insert(
        "README.md".into(),
        fs::read(corpus(name).join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
