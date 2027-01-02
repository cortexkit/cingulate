//! Record permissions given on a page using the same handler that serves apps.
#[path = "support/history_reports.rs"]
mod history_reports;
#[path = "support/output.rs"]
mod output;

use std::{collections::BTreeMap, path::PathBuf};

use history_reports::{row, sample, stamp, write, NOW};
use serde_json::{json, Value};

fn given(id: &str, pressed: &str, rows: Vec<Value>) -> Value {
    json!({"method":"permissions.report_given","params":{
        "id":id,"given_at_ms":NOW - 30_000,"scope":"this_computer","pressed":pressed,"rows":rows
    }})
}

fn denial(id: &str, scope: &str, label: &str) -> Value {
    let mut rule = row("map-denial", "agent-alder", label);
    rule["effect"] = json!("deny");
    rule["words"] = json!({"scope_label":"as_written"});
    let mut call = given(id, "rule_added", vec![rule]);
    call["params"]["scope"] = json!(scope);
    call
}

async fn generate(readme: PathBuf) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut plugin = row("map-allow", "agent-cedar", "Cedar may use Maps");
    plugin["subject_label"] = json!("Maps");
    plugin["words"] = json!({
        "subject_label":"as_written",
        "scope_label":{"code":"may_use_map","values":{"fonso":{"id":"agent-cedar","name":"Cedar"}}}
    });
    let mut one = given("plugin-on", "plugin_on", vec![plugin]);
    one["params"]["by"] = json!({"place":"this_computer"});

    let mut many = given(
        "add-server",
        "server_added",
        vec![
            row("lists", "agent-cedar", "Cedar may list gardens"),
            row("notes", "agent-birch", "Birch may read garden notes"),
        ],
    );
    for row in many["params"]["rows"].as_array_mut().unwrap() {
        row["words"] = json!({"scope_label":"as_written"});
    }
    many["params"]["more"] = json!(2);
    many["params"]["by"] = json!({"place":"paired_computer"});

    let mut here = denial("stop-pinning", "this_computer", "Alder may not pin places");
    here["params"]["by"] = json!({"place":"phone"});
    let everywhere = denial("stop-routing", "all_computers", "Alder may not plan routes");

    let mut worker = row(
        "temp-notes",
        "agent-birch",
        "Birch's worker may read garden notes",
    );
    worker["holder"]["kind"] = json!("worker");
    worker["ends_with_holder"] = json!(true);
    worker["words"] = json!({"scope_label":"as_written"});
    let limited = given("worker-notes", "ability_on", vec![worker]);

    let mut swapped = given(
        "save-calendar",
        "ability_changed",
        vec![row("calendar", "agent-cedar", "Calendar: 1 calendar")],
    );
    swapped["params"]["by"] = json!({"place":"this_computer"});
    let calendars = |count| json!({"scope_label":{"code":"calendars","values":{"count":count}}});
    swapped["params"]["rows"][0]["words"] = calendars(1);
    let mut removed = json!({"method":"permissions.report_removed","params":{
        "id":"save-calendar","removed_at_ms":NOW - 30_000,"scope":"this_computer",
        "pressed":"ability_changed","by":{"place":"this_computer"},
        "rows":[row("calendar", "agent-cedar", "Calendar: 1 calendar")]
    }});
    removed["params"]["rows"][0]["words"] = calendars(1);
    let mut wider = given(
        "wider-calendar",
        "ability_widened",
        vec![row(
            "more-calendars",
            "agent-cedar",
            "Calendar: 2 calendars",
        )],
    );
    wider["params"]["rows"][0]["words"] = calendars(2);

    let mut both = given(
        "read-and-write",
        "plugin_read_and_write",
        vec![row(
            "mail-allow",
            "agent-cedar",
            "Cedar may change things with Mail after asking you",
        )],
    );
    both["params"]["by"] = json!({"place":"this_computer","verified":true});
    both["params"]["rows"][0]["words"] = json!({"scope_label":"as_written"});

    // Two commands that nobody was asked to verify, then one that was verified.
    let command = |id: &str, scope_label: &str| {
        let mut call = given(
            id,
            "command_line",
            vec![row("orchard-key", "agent-cedar", scope_label)],
        );
        call["params"]["by"] = json!({"place":"this_computer"});
        call["params"]["rows"][0]["words"] = json!({"scope_label":"as_written"});
        call
    };
    let label = "Cedar may use the key “Orchard”";
    let mut revoked = command("command-1", label);
    revoked["method"] = json!("permissions.report_removed");
    let params = revoked["params"].as_object_mut().unwrap();
    let at = params.remove("given_at_ms").unwrap();
    params.insert("removed_at_ms".into(), at);
    let mut again = command("command-2", label);
    again["params"]["given_at_ms"] = json!(NOW - 20_000);
    let mut verified = command("command-3", label);
    verified["params"]["given_at_ms"] = json!(NOW - 10_000);
    verified["params"]["by"]["verified"] = json!(true);
    let commands = vec![revoked, again, verified];

    for (name, calls) in [
        ("commands", commands),
        ("plugin-on", vec![one]),
        ("server-added", vec![many]),
        ("denial-here", vec![here]),
        ("denial-everywhere-without-by", vec![everywhere]),
        ("ends-with-holder", vec![limited]),
        ("calendar-swap", vec![swapped, removed]),
        ("more-choices", vec![wider]),
        ("read-and-write", vec![both]),
    ] {
        let ability = calls[0]["params"]["pressed"]
            .as_str()
            .is_some_and(|pressed| pressed.starts_with("ability_"));
        let module = if ability {
            "reserved:cerebellum"
        } else {
            "reserved:plexus"
        };
        write(&mut files, name, sample(stamp(module), calls, false).await);
    }
    history_reports::pin(&mut files, readme);
    files
}

#[tokio::main]
async fn main() {
    let root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/history-given-v1");
    output::config_plan(
        &root,
        "generate_history_given_vectors",
        generate(root.join("README.md")),
        output::ConfigPlanFiles::Complete("history given vector files"),
    )
    .await;
}
