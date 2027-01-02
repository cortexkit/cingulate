//! Record the reports and the history the real handler serves from a scratch store.
#[path = "support/output.rs"]
mod output;

#[path = "support/history_reports.rs"]
mod history_reports;

use std::{collections::BTreeMap, path::PathBuf};

use ck_cingulate::Stamp;
use history_reports::{row, stamp, write, NOW};
use serde_json::{json, Value};
use subc_protocol::scope::{ScopeKind, ScopeStamp};
use subc_protocol::Principal;

const METHOD: &str = "permissions.report_removed";
const PHONE: &str = "0123456789abcdef0123456789abcdef";

fn report(id: &str, pressed: &str, scope: &str, rows: Vec<Value>) -> Value {
    json!({"id":id,"removed_at_ms":NOW - 30_000,"scope":scope,"pressed":pressed,"rows":rows})
}

async fn sample(route: Stamp, reports: Vec<Value>, break_store: bool) -> Value {
    history_reports::sample(
        route,
        reports
            .into_iter()
            .map(|params| json!({"method":METHOD,"params":params})),
        break_store,
    )
    .await
}

async fn generate(readme: PathBuf) -> BTreeMap<String, Vec<u8>> {
    let plugins = stamp("reserved:plexus");
    let abilities = stamp("reserved:cerebellum");
    let mut plugin = report(
        "plugin-off",
        "plugin_off",
        "all_computers",
        vec![row("mail-allow", "agent-cedar", "Cedar may use Mail")],
    );
    plugin["by"] = json!({"place":"this_computer"});

    let mut files = BTreeMap::new();
    write(
        &mut files,
        "plugin-off",
        sample(plugins.clone(), vec![plugin.clone()], false).await,
    );
    let mut duplicate = plugin.clone();
    duplicate["rows"].as_array_mut().unwrap().push(row(
        "second-mail-allow",
        "agent-cedar",
        "Cedar may use Mail",
    ));
    write(
        &mut files,
        "duplicate-permission",
        sample(plugins.clone(), vec![duplicate], false).await,
    );
    let mut changed = plugin.clone();
    changed["rows"][0]["scope_label"] = json!("Change Mail settings");
    write(
        &mut files,
        "repeat",
        sample(
            plugins.clone(),
            vec![plugin.clone(), plugin.clone(), changed],
            false,
        )
        .await,
    );

    let mut server = report(
        "server-removed",
        "server_removed",
        "all_computers",
        (1..=64)
            .map(|i| {
                let (id, name) = [
                    ("agent-cedar", "Cedar"),
                    ("agent-birch", "Birch"),
                    ("agent-alder", "Alder"),
                ][(i - 1) % 3];
                row(
                    &format!("tool-{i}"),
                    id,
                    &format!("{name} may use Map tool {i}"),
                )
            })
            .collect(),
    );
    server["more"] = json!(6);
    write(
        &mut files,
        "server-removed",
        sample(plugins.clone(), vec![server], false).await,
    );

    let mut ability = report(
        "ability-reduced",
        "ability_reduced",
        "this_computer",
        vec![row("calendar", "agent-alder", "Calendar: Work and Home")],
    );
    ability["by"] = json!({"place":"phone","device":PHONE,"verified":true});
    write(
        &mut files,
        "ability-reduced",
        sample(abilities.clone(), vec![ability], false).await,
    );
    let mut narrower = report(
        "only-read",
        "plugin_only_read",
        "all_computers",
        vec![row(
            "mail-allow",
            "agent-cedar",
            "Cedar may change things with Mail after asking you",
        )],
    );
    narrower["by"] = json!({"place":"this_computer"});
    narrower["rows"][0]["words"] = json!({"scope_label":"as_written"});
    write(
        &mut files,
        "only-read",
        sample(plugins.clone(), vec![narrower], false).await,
    );
    let mut deny = report(
        "denial-removed",
        "command_line",
        "this_computer",
        vec![row("mail-denial", "agent-cedar", "Mail to example.test")],
    );
    deny["rows"][0]["effect"] = json!("deny");
    write(
        &mut files,
        "denial-removed",
        sample(plugins.clone(), vec![deny], false).await,
    );
    let no_by = report(
        "ability-off",
        "ability_off",
        "this_computer",
        vec![row("maps", "agent-birch", "Birch may use Maps")],
    );
    write(
        &mut files,
        "without-by",
        sample(abilities, vec![no_by], false).await,
    );

    refusals(&mut files, plugins, plugin).await;
    history_reports::pin(&mut files, readme);
    files
}

async fn refusals(files: &mut BTreeMap<String, Vec<u8>>, plugins: Stamp, good: Value) {
    let mut invalid_reports = Vec::new();
    for (field, invalid) in [
        ("id", json!("bad.press")),
        ("more", json!(0)),
        ("by", Value::Null),
        ("extra", json!(true)),
        ("rows", json!([])),
    ] {
        let mut bad = good.clone();
        bad[field] = invalid;
        invalid_reports.push(bad);
    }
    let session = Stamp {
        scope: Some(
            ScopeStamp::new(
                Principal::Reserved {
                    module_id: "prefrontal".into(),
                },
                "sample-session",
                1,
                ScopeKind::Head,
            )
            .with_owner_authorized(true),
        ),
        ..plugins.clone()
    };
    let phone = Stamp {
        harness: format!("fed-phone:{PHONE}"),
        ..stamp("reserved:callosum")
    };
    write(
        files,
        "refusals",
        json!([
            sample(plugins.clone(), invalid_reports, false).await,
            sample(session, vec![good.clone()], false).await,
            sample(phone, vec![good.clone()], false).await,
            sample(stamp("direct"), vec![good.clone()], false).await,
            sample(plugins, vec![good], true).await,
        ]),
    );
}

#[tokio::main]
async fn main() {
    let root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/history-removals-v1");
    output::config_plan(
        &root,
        "generate_history_removals_vectors",
        generate(root.join("README.md")),
        output::ConfigPlanFiles::Complete("history removal vector files"),
    )
    .await;
}
