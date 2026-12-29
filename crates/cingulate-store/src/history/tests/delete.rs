use super::*;

const PERSON: HistoryPerson<'_> = HistoryPerson {
    surface: None,
    device: Some(PHONE),
    place: None,
    verified: true,
};

#[test]
fn deleting_history_removes_reported_permissions_and_denials() {
    let f = Scratch::new();
    for (id, deny) in [("permission", false), ("rule", true)] {
        let mut row =
            json!({"scope_label":"Allow Maps","holder":{"kind":"agent","agent_id":"agent-cedar"}});
        if deny {
            row["effect"] = json!("deny");
        }
        f.db()
            .record_given_report(
                HistoryPermission {
                    exception: None,
                    row: Some(&row),
                    module: "Garden Tools",
                    module_id: "garden",
                    all_computers: false,
                },
                PermissionReport {
                    id,
                    pressed: "rule_added",
                    rows: &[&row],
                    more: 0,
                },
                HistoryPerson {
                    place: Some("this_computer"),
                    ..HistoryPerson::default()
                },
                1001,
                false,
            )
            .unwrap();
    }
    assert_eq!(f.shown().len(), 2);
    assert_eq!(f.db().delete_history(PERSON, 2000).unwrap(), 2);
    let shown = f.shown();
    assert_eq!(shown.len(), 1);
    assert_eq!(shown[0]["summary"], "History deleted");
    assert!(!f.rows()[0].4.to_string().contains("Allow Maps"));
}

/// A card whose text can be recognized in the file.
fn marked(word: &str) -> Value {
    let mut card = consent();
    card["title"] = json!(format!("{word} title"));
    card["prompt"] = json!(format!("{word} prompt. {}", "Water the beds. ".repeat(20)));
    card
}

fn marked_ask(f: &Scratch, word: &str) -> String {
    f.ask("head", word, |request| {
        request["command"] = json!(format!("echo {word}"));
        request["reason"] = json!("Runs the tests. ".repeat(9));
    })
}

/// Everything that is written on the disk for this store.
pub(super) fn on_disk(f: &Scratch) -> Vec<u8> {
    fn read(folder: &std::path::Path, all: &mut Vec<u8>) {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                read(&path, all);
            } else {
                all.extend(std::fs::read(path).unwrap_or_default());
            }
        }
    }
    let mut all = Vec::new();
    read(f.root.path(), &mut all);
    all
}

pub(super) fn holds(bytes: &[u8], word: &str) -> bool {
    bytes.windows(word.len()).any(|at| at == word.as_bytes())
}

fn asks(f: &Scratch) -> Vec<String> {
    f.db()
        .read(|conn| {
            let mut query = conn.prepare("SELECT elicitation_id FROM access_asks ORDER BY 1")?;
            let rows = query.query_map([], |row| row.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap()
}

#[test]
fn one_entry_says_that_the_history_was_deleted() {
    let f = Scratch::new();
    for now in 1001..1004 {
        let id = f.file(consent());
        f.answer(&id, "deny", now).unwrap();
    }
    let phone = crate::DeviceName {
        name: "Zoe's phone".into(),
        class: Some("phone".into()),
    };
    f.db()
        .keep_device_names(&[(PHONE.to_owned(), phone)].into(), 1003)
        .unwrap();
    assert_eq!(f.db().delete_history(PERSON, 1010).unwrap(), 3);
    assert!(f.db().device_names([PHONE]).unwrap().is_empty());

    let rows = f.rows();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].0.starts_with("hd_"));
    assert_eq!(
        rows[0].4["said"],
        json!({"summary":{"c":"history_deleted"}})
    );
    let deleted = |at: i64| {
        json!({
            "id": f.rows()[0].0,
            "answeredAtMs": at,
            "kind": "history_deleted",
            "summary": "History deleted",
            "choice": {"id":"delete","label":"Deleted","effect":"delete","answer":"Deleted"},
            "answeredBy": {"kind":"person","device":PHONE,"verified":true},
            "words": {
                "summary": {"module":"cingulate","code":"history_deleted"},
                "choice": {"answer":{"module":"cingulate","code":"answer_deleted"}},
            },
        })
    };
    assert_eq!(f.shown(), [deleted(1010)]);
    // Deleting it again takes that entry, too, and leaves a new one.
    assert_eq!(f.db().delete_history(PERSON, 1020).unwrap(), 1);
    assert_eq!(f.shown(), [deleted(1020)]);
}

#[test]
fn only_what_nobody_needs_any_more_is_deleted() {
    let f = Scratch::new();
    let day = RETENTION_MS;
    let old_ask = marked_ask(&f, "old");
    f.db()
        .access_answer(&old_ask, person(None, "deny"), 1001)
        .unwrap();
    let withdrawn_ask = marked_ask(&f, "withdrawn");
    f.db()
        .access_withdraw("reserved:aft", &withdrawn_ask, 1001)
        .unwrap();

    let now = 1001 + day;
    let file = |word: &str| {
        let request = ConsentRequest::decode(marked(word)).unwrap();
        let filed = f.db().create(&identity(), request, now - 20).unwrap();
        filed.record.elicitation_id
    };
    let settle = |word: &str| {
        let id = file(word);
        f.answer(&id, "allow_once", now - 10).unwrap();
        id
    };
    let read = settle("acknowledged");
    let cursor = f.db().answers("owner", 0, now).unwrap().cursor;
    f.db().ack("owner", cursor).unwrap();
    let unread = settle("unread");
    let open = file("open");
    let new_ask = marked_ask(&f, "new");
    f.db()
        .access_answer(&new_ask, person(None, "allow_once"), now - 10)
        .unwrap();
    let open_ask = marked_ask(&f, "waiting");
    let mut kept_asks = vec![new_ask.clone(), open_ask.clone()];
    kept_asks.sort();

    let before = f.db().get_phone(&unread, now).unwrap();
    let revision = |id: &str| f.db().access_get(id).unwrap();
    let asks_before = (revision(&new_ask), revision(&open_ask));
    f.db().delete_history(PERSON, now).unwrap();

    assert_eq!(f.db().get_phone(&read, now).unwrap(), None);
    // An answer that its requester hasn't acknowledged can still be read by it.
    assert!(before.is_some());
    assert_eq!(f.db().get_phone(&unread, now).unwrap(), before);
    let feed = f.db().answers("owner", 0, now).unwrap();
    assert_eq!(feed.records.len(), 1);
    assert_eq!(feed.records[0]["elicitation_id"], unread);
    assert_eq!(feed.records[0]["state"], "answered");
    let open = f.db().get_phone(&open, now).unwrap().unwrap();
    assert_eq!(open.state, State::Pending);
    assert_eq!(asks(&f), kept_asks);
    assert_eq!((revision(&new_ask), revision(&open_ask)), asks_before);

    // The rest goes a day after its answer, with the ordinary clean-up.
    f.db().sweep(now - 11 + day).unwrap();
    assert_eq!(asks(&f), kept_asks);
    f.db().sweep(now - 10 + day).unwrap();
    assert_eq!(asks(&f), [open_ask.as_str()]);
    assert_eq!(f.db().get_phone(&unread, now - 10 + day).unwrap(), None);
    let disk = on_disk(&f);
    assert!(!holds(&disk, "echo new"));
    assert!(holds(&disk, "echo waiting"));
}

#[test]
fn a_deleted_answer_leaves_only_a_tombstone_until_a_day_after_settlement() {
    let mut f = Scratch::new();
    let mut card = marked("Snowdrop");
    card["dedup_key"] = json!("Snowdrop-key");
    let id = f.file(card);
    f.answer(&id, "allow_once", 1001).unwrap();
    let page = f.db().answers("owner", 0, 1002).unwrap();
    f.db().ack("owner", page.cursor).unwrap();
    // Mark the separate input columns as well as the card text.
    f.sql("UPDATE elicitation_answers SET sealed_inputs_json='[\"Snowdrop-input\"]', sealed_answer_sha256='Snowdrop-digest'");
    assert!(holds(&on_disk(&f), "Snowdrop"));
    f.db().delete_history(PERSON, 1003).unwrap();
    assert!(!holds(&on_disk(&f), "Snowdrop"));
    assert!(f.db().get_phone(&id, 1003).unwrap().is_none());
    assert!(f.db().answers("owner", 0, 1003).unwrap().records.is_empty());
    let expires = 1001 + RETENTION_MS;
    f.reopen(expires - 1);
    let outcomes = f.db().outcomes(0, expires - 1).unwrap();
    assert_eq!(outcomes.cursor, page.cursor);
    assert_eq!(
        outcomes.records,
        [json!({"elicitation_id":id,"state":"expired","settled_at":1001})]
    );
    f.db().sweep(expires).unwrap();
    assert!(f.db().outcomes(0, expires).unwrap().records.is_empty());
    assert!(f.db().owner(&id).unwrap().is_none());
}

#[test]
fn the_key_of_a_withdrawn_card_goes_with_its_content() {
    let f = Scratch::new();
    let mut card = marked("Snowdrop");
    card["dedup_key"] = json!("Snowdrop-key");
    let id = f.file(card);
    f.db().withdraw("owner", &id, 1001).unwrap();
    let expires = 1001 + RETENTION_MS;
    f.db().sweep(expires).unwrap();
    f.db().delete_history(PERSON, expires).unwrap();
    assert!(!holds(&on_disk(&f), "Snowdrop"));
    // The settlement itself stays for a requester that hasn't acknowledged it.
    assert!(f.db().owner(&id).unwrap().is_some());
}

#[test]
fn settled_requests_stay_when_nobody_deletes_the_history() {
    let f = Scratch::new();
    let id = marked_ask(&f, "kept");
    f.db()
        .access_answer(&id, person(None, "deny"), 1001)
        .unwrap();
    f.db().sweep(1001 + 100 * RETENTION_MS).unwrap();
    assert_eq!(asks(&f), [id]);
}

#[test]
fn deleted_text_is_gone_from_the_file_and_its_log() {
    let mut f = Scratch::new();
    // Older versions didn't overwrite what they deleted.
    f.sql("PRAGMA secure_delete=OFF");
    // Enough rows that the database moves some between its pages. An answer
    // writes a card anew, so each text has been in more than one place.
    for number in 0..60 {
        let id = f.file(marked(&format!("Hyacinth{number}")));
        f.answer(&id, "allow_once", 1001).unwrap();
        let ask = marked_ask(&f, &format!("Lavender{number}"));
        f.db()
            .access_answer(&ask, person(None, "allow_once"), 1001)
            .unwrap();
    }
    let cursor = f.db().answers("owner", 0, 1002).unwrap().cursor;
    f.db().ack("owner", cursor).unwrap();
    let words = ["Hyacinth", "Lavender"];
    let disk = on_disk(&f);
    assert!(words.iter().all(|word| holds(&disk, word)));

    let now = 1001 + RETENTION_MS;
    f.sql("PRAGMA secure_delete=ON");
    f.db().delete_history(PERSON, now).unwrap();
    let disk = on_disk(&f);
    for word in words {
        assert!(!holds(&disk, word), "{word}");
    }
    // The store still opens after its file was written anew.
    f.reopen(now);
}
