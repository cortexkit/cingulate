use std::{
    collections::BTreeMap,
    fs,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_store::ScopeIdentity;
use ck_cingulate::{AccessRuntime, NoticeResult, ResolvedAgent, Resolver, ScopeLife, Stamp};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::ScopeKind;

use crate::{
    list_signature::digest,
    option_grant_input::{email_card, Permission},
    support::{corpus, operator, owner, stamp, worker, Fixture, NOW},
};

pub const CORPUS: &str = "card-words-v1";

fn base(title: &str, prompt: &str, target: &str) -> Value {
    json!({
        "kind":"consent", "title":title, "prompt":prompt, "target":{"kind":"app", "label":target},
        "options":[{"id":"allow", "label":"Allow once", "effect":"grant"},
            {"id":"deny", "label":"Not now", "effect":"decline"}],
        "default":"deny", "on_expiry":"deny", "urgency":"normal", "material_damage":false,
        "late_execution":"notify_only", "scope":{},
        "words":{"title":"as_written", "prompt":"as_written", "target":{"label":"as_written"},
            "options":{"allow":{"label":{"code":"allow_once"}},"deny":{"label":{"code":"not_now"}}}}
    })
}

pub fn spending() -> Value {
    let mut card = base(
        "Go over the daily limit by $2.50?",
        "Allow this run to spend $2.50 over today's limit?",
        "Spending",
    );
    card["dedup_key"] = json!("daily-limit");
    card["options"][0]["label"] = json!("Allow $2.50 over the limit");
    card["facts"] = json!([
        {"label":"Daily limit","value":"$10.00"},
        {"label":"Total with this run","value":"$12.50"}
    ]);
    let money = |nanos: u64| json!({"currency":"USD","nanos":nanos});
    card["words"]["title"] =
        json!({"code":"over_daily_limit", "values":{"amount":money(2_500_000_000)}});
    card["words"]["prompt"] =
        json!({"code":"run_over_daily_limit", "values":{"amount":money(2_500_000_000)}});
    card["words"]["facts"] = json!([
        {"label":{"code":"daily_limit"},"value":{"code":"amount","values":{"amount":money(10_000_000_000)}}},
        {"label":{"code":"total_with_run"},"value":{"code":"amount","values":{"amount":money(12_500_000_000)}}}
    ]);
    card["words"]["options"]["allow"]["label"] =
        json!({"code":"allow_over_limit", "values":{"amount":money(2_500_000_000)}});
    card
}

pub fn plugin() -> Value {
    let mut card = email_card(Permission::new(1, "plexus", NOW).filed());
    card["options"][0]["require_presence"] = json!(true);
    card["words"] = json!({
        "title":{"code":"send_email","values":{}}, "prompt":{"join":"sentences","of":[
            {"code":"wants_to_send_email","module":"sample-mail","values":{
                "sender":{"id":"agent_0123456789abcdef","name":"Cedar"},"plugin":{"id":"gmail","name":"Gmail"}
            }}]}, "target":{"label":"as_written"}, "options":{
            "send":{"label":{"code":"send"}},
            "always_exact":{"label":{"code":"always_allow_recipient","values":{"recipient":"anna@example.com","where":"signed_computers"}},
                "local_label":{"code":"always_allow_recipient","values":{"recipient":"anna@example.com","where":"this_computer"}}},
            "decline":{"label":{"code":"dont_send"}}
        }
    });
    card
}

pub fn picks() -> Value {
    let mut card = base(
        "Choose calendars",
        "Which calendars may Cedar read?",
        "Calendar",
    );
    card["dedup_key"] = json!("calendar-choices");
    card["card_picks"] = json!({"sections":[{"key":"calendars","kind":"calendar","label":"Calendars",
    "item_noun":"calendars", "min":1,"max":2,"options":[
        {"id":"work","label":"Work calendars","name":"Cedar's calendars","detail":"cedar@example.com"},
        {"id":"work-week","label":"Work week","in":"work"}
    ]}]});
    card["picks_digest"] = json!("example-calendar-list");
    card["words"]["title"] = json!({"code":"choose_calendars"});
    card["words"]["prompt"] = json!({"code":"which_calendars_to_read","values":{"agent":{"id":"agent_0123456789abcdef","name":"Cedar"}}});
    card["words"]["picks"] = json!({"calendars":{"label":{"code":"calendar_heading"},
        "item_noun":{"code":"calendar_noun"},"rows":{"work":{"label":"as_written","name":"as_written","detail":"as_written"},
            "work-week":{"label":"as_written"}}}});
    card
}

fn automation() -> Value {
    let mut card = base(
        "Update the orchard report?",
        "The report now runs every hour.",
        "Orchard report",
    );
    card["kind"] = json!("package");
    card["package"] = json!({"package":"orchard-report","version":2,"code_hash":"ab".repeat(32),
        "script":"echo summary","manifest_json":"{}"});
    card["warnings"] = json!(["This report may send more mail."]);
    card["comparison"] = json!({"against":"Version 1", "rows":[{"label":"Interval","change":"changed","before":"Daily","after":"Hourly"}]});
    card["dry_run_text"] =
        json!({"summary":"Dry run", "would":["Send one email to cedar@example.com"],"problems":[]});
    card["explanation"] =
        json!({"label":"About the report","text":"I wrote it to count the apple crates."});
    card["words"]["title"] = json!({"code":"update_report","values":{"report":"Orchard report"}});
    card["words"]["prompt"] = json!({"code":"report_interval","values":{"interval":3_600_000}});
    card["words"]["warnings"] = json!([{"code":"may_send_more_mail"}]);
    card["words"]["comparison"] = json!({"against":{"code":"version","values":{"number":1}}, "rows":[
        {"label":{"code":"interval"},"before":{"code":"daily"},"after":{"code":"hourly"}}
    ]});
    card["words"]["dry_run_text"] = json!({"summary":{"code":"dry_run"}, "would":[
        {"code":"send_one_email","values":{"recipient":"cedar@example.com"}}
    ],"problems":[]});
    card["words"]["explanation"] = json!({"label":{"code":"about_report"}});
    card
}

fn password() -> Value {
    let mut card = base(
        "Enter a one-use password",
        "The password opens only for this command.",
        "Terminal",
    );
    card["inputs"] = json!([{"kind":"sealed_text", "id":"password", "label":"Sudo password", "max_bytes":64,
        "hpke":{"suite":cingulate_decode::SEALED_TEXT_SUITE, "public_key":URL_SAFE_NO_PAD.encode([7u8;32])}}]);
    card["words"]["title"] = json!({"code":"enter_one_use_password"});
    card["words"]["prompt"] = json!({"code":"password_opens_for_this_command"});
    card["words"]["inputs"] = json!({"password":{"label":{"code":"sudo_password"}}});
    card
}

fn sandbox() -> Value {
    json!({"kind":"sandbox_escape", "sandbox_escape":{
        "call_key":"read-orchard-folder", "command":"ls /example/orchard", "cwd":"/example/orchard",
        "shell":"/bin/sh", "escapes_level":"standard", "background":false, "partly_read":true,
        "reason":"List the orchard folder", "expires_in_ms":300000
    }})
}

pub async fn exchange(f: &Fixture, route: &Stamp, method: &str, params: Value) -> Value {
    let request = json!({"method":method,"params":params});
    let reply = match f
        .handler
        .handle_stamped(route, &serde_json::to_vec(&request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        other => panic!("{method}: {other:?}"),
    };
    json!({"request":request,"reply":reply})
}

pub async fn get(f: &Fixture, id: &str, features: Value) -> Value {
    exchange(
        f,
        &operator(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":features}),
    )
    .await
}

pub fn result(exchange: &Value) -> &Value {
    exchange["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{exchange}"))
}

pub async fn recorded() -> BTreeMap<String, Value> {
    let f = Fixture::open(None).await;
    f.pin_store_instance("0123456789abcdef0123456789abcdef");
    let aft = worker::stamp("aft", ScopeKind::Head);
    let mut cases = BTreeMap::new();
    for (name, who, card, app_features) in [
        ("spending", owner(), spending(), json!([])),
        (
            "plugin",
            owner(),
            plugin(),
            json!(["option-grant", "option-presence"]),
        ),
        ("picks", owner(), picks(), json!([])),
        (
            "automation",
            stamp("reserved:prefrontal"),
            automation(),
            json!([]),
        ),
        ("password", aft.clone(), password(), json!([])),
        (
            "sandbox",
            aft.clone(),
            sandbox(),
            json!(["sandbox-escape-approval"]),
        ),
    ] {
        let filing = exchange(&f, &who, "consent.request", card).await;
        let id = result(&filing)["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        cases.insert(format!("{name}-file"), filing);
        let app = get(&f, &id, app_features).await;
        result(&app);
        cases.insert(format!("{name}-app"), app);
        if name == "plugin" {
            let app = get(&f, &id, json!([])).await;
            result(&app);
            cases.insert("plugin-app-without-signing".into(), app);
        }
        if name == "picks" {
            let get = exchange(&f, &who, "consent.get", json!({"elicitation_id":id})).await;
            result(&get);
            cases.insert("picks-requester-get".into(), get);
        }
    }
    let mut changed = spending();
    // The same English from another phrase, as after an update of the module.
    changed["words"]["title"]["code"] = json!("over_limit");
    changed["words"]["title"]["values"]["period"] = json!("day");
    let repeat = exchange(&f, &owner(), "consent.request", changed).await;
    let id = result(&repeat)["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    cases.insert("spending-refile".into(), repeat);
    cases.insert("spending-refiled-app".into(), get(&f, &id, json!([])).await);
    let list = exchange(
        &f,
        &operator(),
        "consent.list_pending",
        json!({"clientFeatures":["option-grant","option-presence"]}),
    )
    .await;
    result(&list);
    cases.insert("app-list".into(), list);
    for name in [
        "missing-fact",
        "extra-fact",
        "unknown-join",
        "unnamed-thing",
        "fixed-kind",
    ] {
        let mut bad = spending();
        let mut who = owner();
        match name {
            "missing-fact" => {
                bad["words"]["facts"].as_array_mut().unwrap().pop();
            }
            "extra-fact" => {
                bad["words"]["facts"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"label":"as_written","value":"as_written"}));
            }
            "unknown-join" => {
                bad["words"]["title"] = json!({"join":"dashes","of":[{"code":"daily_limit"}]})
            }
            "unnamed-thing" => {
                bad["words"]["title"] =
                    json!({"code":"needs_more_access","values":{"plugin":{"id":"example"}}})
            }
            "fixed-kind" => {
                who = aft.clone();
                bad = sandbox();
                bad["words"] = json!({"command_note":{"code":"partly_read"}});
            }
            _ => unreachable!(),
        }
        let case = exchange(&f, &who, "consent.request", bad).await;
        assert_eq!(
            case["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}: {case}"
        );
        cases.insert(format!("refused-{name}"), case);
    }
    record_permissions(&mut cases).await;
    cases
}

#[derive(Default)]
struct Names(AtomicBool);

#[async_trait]
impl Resolver for Names {
    async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
        Ok(self.0.load(Ordering::SeqCst).then(|| ResolvedAgent {
            name: Some("Cedar".into()),
            retired: false,
        }))
    }
}

pub struct PermissionRuntime;

#[async_trait]
impl AccessRuntime for PermissionRuntime {
    async fn describe(&self, _: &ScopeIdentity) -> Result<ScopeLife, String> {
        Ok(ScopeLife::Live(worker::head()))
    }

    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Delivered
    }

    fn is_macos(&self) -> bool {
        true
    }
}

pub fn permission(key: &str, paths: &[&str], pattern: &str) -> Value {
    json!({"kind":"tool_permission", "call_key":key, "tool":"read", "operation":"read",
        "paths":paths, "pattern":pattern, "reason":"Read the inventory.", "args_hash":"example",
        "words":{"reason":{"code":"read_inventory"}}})
}

async fn record_permissions(cases: &mut BTreeMap<String, Value>) {
    let names = Arc::new(Names::default());
    let f =
        Fixture::open_with_resolver(None, cingulate_store::CHANGE_LOG_ROWS, names.clone()).await;
    f.handler.set_access_runtime(Arc::new(PermissionRuntime));
    f.pin_store_instance("0123456789abcdef0123456789abcdef");
    let head = worker::stamp("aft", ScopeKind::Head);
    let worker = worker::stamp("aft", ScopeKind::Worker);
    let mut quick = head.clone();
    quick.scope = quick
        .scope
        .map(|scope| scope.with_attributes(subc_protocol::scope::ScopeAttributes::new()));
    let path = "/example/orchard/inventory.txt";
    let mut file = permission("file", &[path], path);
    file["no_answer"] = json!("Skip the orchard\u{202e} report.");
    file["words"]["no_answer"] =
        json!({"code":"skip_report","values":{"report":"orchard\u{202e} report"}});
    let mut unworded = permission("unworded-file", &[path], path);
    unworded.as_object_mut().unwrap().remove("words");
    let mut command = permission("command", &["/example/orchard"], "ls");
    command["operation"] = json!("exec");
    command["tool"] = json!("shell");
    command["command"] = json!("ls");
    command["reason"] = json!("List the orchard folder.");
    command["words"]["reason"] = json!({"code":"list_orchard"});
    let mut clean_sandbox = sandbox();
    clean_sandbox["sandbox_escape"]
        .as_object_mut()
        .unwrap()
        .remove("partly_read");
    let mut worker_card = permission("worker", &[path], path);
    worker_card["head_policy"] = json!("not_held");
    worker_card["reason"] = json!("I want to compare this with my notes.");
    worker_card["words"]["reason"] = json!("as_written");
    let mut worker_folder = permission("worker-folder", &[path], "/example/orchard/**");
    worker_folder["head_policy"] = json!("not_held");
    let mut sandbox_always = clean_sandbox.clone();
    sandbox_always["sandbox_escape"]["call_key"] = json!("outside-inventory");
    sandbox_always["sandbox_escape"]["escapes_level"] = json!("credentials");
    sandbox_always["sandbox_escape"]["always_programs"] =
        json!({"project_root":"/example/orchard","programs":["/usr/bin/ls"]});
    let mut named_later = Vec::new();
    for (name, who, filing) in [
        ("file", &head, file),
        (
            "folder",
            &head,
            permission("folder", &["/example/orchard"], "/example/orchard/**"),
        ),
        (
            "common-folder",
            &head,
            permission(
                "common-folder",
                &[path, "/example/orchard/plan.md"],
                "/example/orchard/**",
            ),
        ),
        (
            "separate-folders",
            &head,
            permission(
                "separate-folders",
                &[r"C:\orchard\plan.md", r"D:\inventory.txt"],
                "*",
            ),
        ),
        ("command", &head, command),
        ("worker", &worker, worker_card),
        (
            "quick-session",
            &quick,
            permission("quick-session", &[path], path),
        ),
        (
            "hidden-path",
            &head,
            permission(
                "hidden-path",
                &["/example/orchard/a\u{202e}.txt"],
                "/example/orchard/a\u{202e}.txt",
            ),
        ),
        (
            "line-break-path",
            &head,
            permission(
                "line-break-path",
                &["/example/orchard/a\nb.txt"],
                "/example/orchard/a\nb.txt",
            ),
        ),
        (
            "macos",
            &head,
            json!({"kind":"macos_permission","folder":"/example/orchard",
            "program":"Cedar Sync","steps":"Open System Settings.",
            "words":{"steps":{"module":"aft","code":"open_system_settings"}}}),
        ),
        ("sandbox-without-note", &head, clean_sandbox),
        ("unworded-file", &head, unworded),
        ("unnamed-file", &head, permission("unnamed-file", &[], "**")),
        ("worker-folder", &worker, worker_folder),
        ("sandbox-always", &head, sandbox_always),
    ] {
        let filed = exchange(&f, who, "consent.request", filing).await;
        let id = result(&filed)["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        cases.insert(format!("{name}-file"), filed);
        if matches!(name, "worker" | "worker-folder") {
            let relay = stamp("reserved:prefrontal");
            let answer = exchange(
                &f,
                &relay,
                "consent.answer",
                json!({
                    "elicitation_id":id,"answer":"escalate","note":"Please review this read.",
                    "answered_by":worker::head()
                }),
            )
            .await;
            assert_eq!(result(&answer)["ok"], true);
            cases.insert(format!("{name}-head-answer"), answer);
        }
        if matches!(name, "worker" | "sandbox-without-note") {
            let read = exchange(&f, who, "consent.get", json!({"elicitation_id":id})).await;
            result(&read);
            cases.insert(format!("{name}-requester-get"), read);
        }
        let features = if name == "sandbox-always" {
            json!(["sandbox-escape-approval", "sandbox-escape-always"])
        } else {
            json!(["sandbox-escape-approval"])
        };
        let app = get(&f, &id, features).await;
        result(&app);
        cases.insert(format!("{name}-app"), app);
        if name == "sandbox-always" {
            // An app that shows the label as it comes gets the clearer one.
            let features = json!([
                "sandbox-escape-approval",
                "sandbox-escape-always",
                "sandbox-escape-always-label"
            ]);
            let app = get(&f, &id, features).await;
            result(&app);
            cases.insert("sandbox-always-label-app".into(), app);
        }
        if matches!(name, "file" | "worker" | "worker-folder") {
            named_later.push((name, id));
        }
    }
    names.0.store(true, Ordering::SeqCst);
    for (name, id) in named_later {
        cases.insert(
            format!("{name}-app-after-name"),
            get(&f, &id, json!(["sandbox-escape-approval"])).await,
        );
    }
    let mut missing = permission("missing-words", &[path], path);
    missing["words"] = json!({});
    let mut extra = permission("extra-words", &[path], path);
    extra["words"]["no_answer"] = json!("as_written");
    for (name, filing) in [
        ("refused-missing-reason", missing),
        ("refused-extra-text", extra),
    ] {
        let case = exchange(&f, &head, "consent.request", filing).await;
        assert_eq!(
            case["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}: {case}"
        );
        cases.insert(name.into(), case);
    }
    record_short_permissions(cases).await;
}

async fn record_short_permissions(cases: &mut BTreeMap<String, Value>) {
    let f = Fixture::open_with_home("/Users/alice").await;
    let who = worker::stamp("aft", ScopeKind::Head);
    let path = "/Users/alice/Work/Projects/Tools/orchard-with-the-long-folder-name/inventory.txt";
    for (name, paths, pattern) in [
        ("home-file", vec![path], path),
        ("home-folder", vec![path], "/Users/alice/Work/**"),
        (
            "home-common-folder",
            vec![path, "/Users/alice/Work/plan.md"],
            "/Users/alice/Work/**",
        ),
        (
            "home-long-folder",
            vec![path],
            "/Users/alice/Work/Projects/Tools/orchard-with-the-long-folder-name/**",
        ),
        ("home-itself", vec!["/Users/alice"], "/Users/alice/**"),
        (
            "home-neighbor",
            vec!["/Users/alice-work/notes.txt"],
            "/Users/alice-work/**",
        ),
        (
            "windows-file",
            vec![r"C:\Users\zoe\garden\plan.md"],
            r"C:\Users\zoe\garden\**",
        ),
    ] {
        let mut filing = permission(name, &paths, pattern);
        if name == "home-folder" {
            filing["words"]["reason"] = json!({"code":"permission_read_tree"});
        }
        let filed = exchange(&f, &who, "consent.request", filing).await;
        let id = result(&filed)["elicitation_id"].as_str().unwrap();
        let app = get(&f, id, json!([])).await;
        result(&app);
        cases.insert(format!("{name}-file"), filed);
        cases.insert(format!("{name}-app"), app);
    }
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut samples = serde_json::to_vec_pretty(&recorded().await).unwrap();
    samples.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md".into(),
            fs::read(corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cards.json".into(), samples),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
