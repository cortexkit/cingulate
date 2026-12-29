//! One recorded filing for every kind of card, and what its entry says.
use sha2::{Digest, Sha256};

use super::*;

struct Case {
    file: &'static str,
    pointer: &'static str,
    choice: &'static str,
    summary: &'static str,
    details: Value,
}

fn case<const N: usize>(
    file: &'static str,
    pointer: &'static str,
    choice: &'static str,
    summary: &'static str,
    details: [(&str, &str); N],
) -> Case {
    Case {
        file,
        pointer,
        choice,
        summary,
        details: if N == 0 { Value::Null } else { pairs(details) },
    }
}

fn pairs<const N: usize>(pairs: [(&str, &str); N]) -> Value {
    pairs
        .iter()
        .map(|(label, value)| match *label {
            "Command" => json!({"label":label,"value":value,"code":true}),
            _ => json!({"label":label,"value":value}),
        })
        .collect()
}

/// An empty list means that the title, the prompt and the facts say it all.
fn cases() -> Vec<Case> {
    const COMMAND: &str =
        "  printf '%s\\n' 'Garden inventory'\n\tprintf '%s\\n' 'End of example'  ";
    const ONE: &str = "{computer:10000000000000000000000000000000}";
    vec![
        case("elicitation-request-v1/valid/app-grant-once.json","","allow_once","Allow app access",[]),
        case("consent-card-picks-v2/cases.json","/request/params","approve","Install Garden Planner",[]),
        case("consent-card-no-answer-v1/file-request.json","/params","check_now","Decide about flow-x",[]),
        case("basal-flow-install-cards-served-v1.2/package-register-request.json","/params","allow","Install sample-template v1",[("Runs","on an interval each agent sets"),("Can read","Nothing"),("Can change","Nothing"),("Notifies","Nothing")]),
        case("basal-flow-install-cards-served-v1.2/agent-update-v2-request.json","/params","approve","Install the automation \"sample-queue v2\"",[]),
        case("basal-flow-install-cards-served-v1.2/flow-secrets-request.json","/params","approve","Install the automation \"sample-vault v1\"",[("Runs","Every hour"),("Can read","Nothing"),("Can change","Nothing"),("Notifies","Nothing"),("inventory-token","Sent only to service.test/inventory · GET"),("status-token","Sent only to service.test/status · GET")]),
        case("flow-install-entry-statements-v1/mixed-local-desktop.json","/filing/params","install","Install the automation \"crash watcher\"",[("crash-key","Sent only to api.appstoreconnect.apple.com/v1/apps · GET, POST"),("crash-key","Sent only to api.appstoreconnect.apple.com/v1/apps · DELETE, GET, POST"),("key","Sent only to x.test/repos/a · GET")]),
        case("flow-install-grants-v2/real-mixed-flow-and-connection.json","/filing/params","approve","Install the automation \"daily-fetch v7\"",[("Runs","Every hour"),("Can read","Nothing"),("Can change","Nothing"),("Reaches the web","api.anthropic.com (GET)\napi.openai.com (GET)"),("Uses secrets","anthropic provider for api.anthropic.com\nfetch-key (credential apikey:openai) for api.openai.com"),("Notifies","Nothing"),("anthropic","Sent only to api.anthropic.com/v1 · GET"),("daily-fetch","credential:apikey:openai · Can send: Use this secret · Sent only to api.openai.com/v1 · GET · Version 7 on {computer:0000000000000000000000000000000b}")]),
        case("secret-use-approval-v1/filer-request.json","/params","allow","Use \"key\" for x.test",[("key","Sent only to x.test/repos/a")]),
        case("desktop-answers-requester-v1/secret-use-site-login-allow.json","/filing/request/params","decline","Use \"login\" for x.test",[("login","Sent only to https://x.test")]),
        case("local-secret-cards-served-v1.3/sudo-vault-request.json","","allow","Use \"sudo\" for sudo",[("sudo","Used by sudo on {computer:fed-computer:22222222222222222222222222222222}"),("Command","apt upgrade"),("Folder","/home/alice"),("What for","update packages")]),
        case("local-secret-cards-served-v1.3/ssh-vault-request.json","","allow","Use \"signing:local-use-vector\" for SSH to alice@127.0.0.1",[("signing:local-use-vector","Used by SSH for alice@127.0.0.1:22"),("Command","ssh alice@127.0.0.1"),("Folder","/home/alice")]),
        case("sandbox-escape-v1/always.json","/file-with-worktrees/params","run_once","Run a command outside the sandbox",[("Command",COMMAND),("Folder","/example/orchard"),("What for","Show the inventory report in the example folder.")]),
        case("sandbox-escape-v1/always.json","/file-with-worktrees/params","always_programs","Run a command outside the sandbox",[("Command",COMMAND),("Folder","/example/orchard"),("What for","Show the inventory report in the example folder."),("Always allowed programs","/example/bin/inventory\n/example/bin/report"),("Project","/example/orchard"),("Also in its worktrees","/example/orchard-spring\n/example/orchard-autumn")]),
        case("vault-access-cards-served-v1/enroll-four-grants-filing-request.json","/params","allow","Let the new program sample-four-grants use the vault",[("New program","sample-four-grants (Four Grants Plugin)"),("enrolled:sample-four-grants","read apikey:openai"),("enrolled:sample-four-grants","see that apikey:anthropic exists"),("enrolled:sample-four-grants","read every entry of llm-provider"),("enrolled:sample-four-grants","see every entry of web-search")]),
        case("vault-access-cards-served-v1/grant-unusual-strings-filing-request.json","/params","decline","Give reserved:módulo.ñ/β:1 (test) more access to the vault",[("reserved:módulo.ñ/β:1 (test)","see that apikey:café-☕/über.prod exists")]),
        case("vault-recovery-passkey-served-v1.1/recovery-passkey-filing-request.json","/params","allow","Make a recovery passkey file for {computer:fed-computer:9a2db2e23f1504cd056606553ac049c5}",[]),
        case("config-plan-files-v1/phone-approve.json","/filing/params","approve","Change settings of example-module, another-module",[("Setting","Safety level"),("Setting","example-module: all settings"),("Setting","example-module: settings.enabled (project example-project)"),("Settings file","Change .cortexkit/example-module.jsonc in /home/example/repos/project"),("Settings file","Accept .cortexkit/example-module.jsonc in /home/example/repos as it was then"),("Settings file","Accept that .cortexkit/another-module.jsonc in /home/example/repos/project was deleted")]),
        case("grant-card-v2/cases.json","/cases/1/file/params","approve","2 permissions for 1 Fonso, on 2 computers.",[("{agent:agent-example}","github_app:20418 in example-org/repo-00 · Can read: Read, Read check runs · Can change: Change · Can send: Send"),("{agent:agent-example}","github_app:20418 in example-org/repo-01 · Can read: Read check runs"),("Computers","{computer:10000000000000000000000000000000}, {computer:20000000000000000000000000000000}")]),
        case("grant-card-secrets-v1/cases.json","/cases/15/file/params","approve","Secret sudo-password, used by sudo on {computer:10000000000000000000000000000000}. For {agent:agent-A}, on {computer:10000000000000000000000000000000}.",[("{agent:agent-A}","Secret sudo-password · Can send: Use this secret · Used by sudo on {computer:10000000000000000000000000000000} · Covers only this Fonso, not its workers"),("Computers",ONE)]),
        case("grant-card-secrets-v1/cases.json","/cases/0/file/params","decline","Secret github-token, sent only to api.github.com/repos. For the automation daily-fetch, on {computer:10000000000000000000000000000000}.",[("daily-fetch","Secret github-token · Can send: Use this secret · Sent only to api.github.com/repos · GET, POST · Version 7 on {computer:10000000000000000000000000000000}"),("Computers",ONE)]),
        case("grant-card-alternatives-v1/cases.json","/served/file/params","grant:16161616161616161616161616161616","Secret github-token, sent only to *.github.com/repos. For {agent:agent-A}, on {computer:10000000000000000000000000000000}.",[("{agent:agent-A}","Secret github-token · Can send: Use this secret · Sent only to *.github.com/repos · Covers only this Fonso, not its workers"),("Computers",ONE)]),
        case("grant-card-alternatives-v1/cases.json","/served/file/params","grant:24242424242424242424242424242424","Secret github-token, sent only to *.github.com/repos. For {agent:agent-A} and its workers, on {computer:10000000000000000000000000000000}.",[("{agent:agent-A}","Secret github-token · Can send: Use this secret · Sent only to *.github.com/repos · Covers the Fonso and all its workers"),("Computers",ONE)]),
        case("secret-rule-port-v1/permission-card.json","/paired-phone/file/params","approve","Secret home-server-key, sent only to 192.0.2.10, [2001:db8::1]:8443/v1, api.example.com/v1, nas.home.example:8443. For…",[("{agent:agent-A}","Secret home-server-key · Can send: Use this secret · Sent only to 192.0.2.10, [2001:db8::1]:8443/v1, api.example.com/v1, nas.home.example:8443 · Covers only this Fonso, not its workers"),("Computers","{computer:10000000000000000000000000000000}, {computer:20000000000000000000000000000000}")]),
        case("secret-sign-in-v1/permission-card.json","/paired-phone/file/params","grant:37373737373737373737373737373737","Secret example-login, to sign in to https://login.example.test. For {agent:agent-A}, on {computer:22222222222222222222222222222222}.",[("{agent:agent-A}","Secret example-login · Can send: Sign in with this login · Sent only to https://login.example.test · Covers only this Fonso, not its workers"),("Computers","{computer:22222222222222222222222222222222}")]),
        case("secret-sign-in-v1/worker-card.json","/paired-phone/file/params","allow","Sign in to login.example.test with \"example-login\"",[("example-login","Sign in with this login · Sent only to https://login.example.test")]),
        case("secret-rule-port-v1/install-card.json","/paired-phone/file/params","install","Install the automation \"daily-fetch\"",[("example-key","Sent only to api.example.com/v1 · GET"),("home-server-key","Sent only to nas.home.example:8443 · GET")]),
        case("grant-card-alternatives-v1/cases.json","/served/file/params","decline","Secret github-token, sent only to *.github.com/repos. For {agent:agent-A}, on {computer:10000000000000000000000000000000}.",[("{agent:agent-A}","Secret github-token · Can send: Use this secret · Sent only to *.github.com/repos"),("Computers",ONE)]),
        case("grant-card-batch-v2/two-records.json","/filing/params","approve","2 permissions for 1 Fonso and 1 automation, on {computer:10000000000000000000000000000000}.",[("{agent:agent-A}","Secret github-token · Can send: Use this secret · Sent only to api.github.com/repos · Covers only this Fonso, not its workers"),("daily-fetch","Secret github-token · Can send: Use this secret · Sent only to api.github.com/repos · GET, POST · Version 7 on {computer:10000000000000000000000000000000}"),("Computers",ONE)]),
        case("bot-grants-served-v1/named-cards.json","/cases/0/file/params","approve","4 permissions for 3 Fonsos, on {computer:0000000000000000000000000000000a}.",[("{agent:agent_example_a}","example-one-alfonso in example-org/demo · Can read: Read · Can change: Change · Can send: Send"),("{agent:agent_example_a}","example-one-alfonso in example-org/site · Can read: Read · Can change: Change · Can send: Send"),("{agent:agent_example_b}","example-two-alfonso in example-org/tools · Can read: Read · Can change: Change · Can send: Send"),("{agent:agent_example_c}","example-three-alfonso in example-org/docs · Can read: Read · Can change: Change · Can send: Send"),("Computers","{computer:0000000000000000000000000000000a}")]),
    ]
}

/// Answer a card from a paired phone, with what its kind asks for.
fn answer(f: &Scratch, id: &str, params: &Value, choice: &str) -> AnswerOutcome {
    let store = f.db();
    let phone = AnswerProvenance {
        device: Some(PHONE),
        surface: None,
    };
    let here = AnswerProvenance {
        device: None,
        surface: Some("operator_app"),
    };
    let request = store.get_phone(id, 1001).unwrap().unwrap().request;
    let approves = choice != "decline";
    let result = if request.config_plan.is_some() {
        let statement = URL_SAFE_NO_PAD.encode(r#"{"v":"ck-config-consent/v3"}"#);
        let answer = ConfigPlanAnswer {
            choice,
            route: Some(ConfigPlanAnswerRoute::Paired(PHONE)),
            statement: Some(&statement),
            signature: Some(SIGNATURE),
            expected_round: 0,
        };
        store.answer_config_plan(id, answer, 1001)
    } else if let Some(grant) = request.grant.as_ref().filter(|_| approves) {
        let things = grant.signed_things(choice).unwrap();
        if things.records.is_empty() {
            let signature = json!({"signer":"ab".repeat(32),"signature_b64url":SIGNATURE});
            let signature = GrantSignature::parse(Some(&signature)).unwrap();
            store.approve_grant(id, phone, &signature, 1001)
        } else {
            let approval = GrantApproval::GrantCard(&sign_things(&things));
            store.answer_grant_card(id, choice, phone, approval, 1001)
        }
    } else if let Some(flow) = request
        .flow_install_secrets()
        .unwrap()
        .filter(|flow| !flow.grants.is_empty())
    {
        let things = cingulate_decode::SignedThings {
            vault_envelope: false,
            ..flow.signed_things()
        };
        store.approve_flow_install_grants(
            id,
            choice,
            phone,
            None,
            CardPicksAnswer::default(),
            &sign_things(&things),
            1001,
        )
    } else {
        let selections = json!({"calendars":["volunteers"],"chats":["garden-club"]});
        let worktrees = json!(true);
        let picks = request.card_picks.is_some();
        let answer = CardPicksAnswer {
            selections: picks.then_some(&selections),
            digest: picks.then_some(&params["picks_digest"]),
            include_worktrees: (choice == "always_programs").then_some(&worktrees),
            presence: PresenceProof::ProductionPhone,
            ..CardPicksAnswer::default()
        };
        // The vault takes an approval on its own computer itself.
        let from = if request.is_secret_card() {
            here
        } else {
            phone
        };
        store.answer_with_card_picks(id, choice, from, None, None, answer, 1001)
    };
    result.unwrap().value
}

#[test]
fn each_group_of_permissions_names_its_own_computers_with_or_without_a_card() {
    use super::options::input::{agent, Permission, LAPTOP, PACKAGE, STUDIO};
    let entry = |id, name, machine: &str| {
        let mut permission = Permission::new(id, "plexus", 1000);
        permission.decision = cingulate_grant::Decision::KeepExisting;
        permission.rows[0].holder = agent(name);
        permission.filed_for(vec![machine.to_owned()])
    };
    let records = [
        entry(1, "cedar", LAPTOP),
        entry(2, "birch", LAPTOP),
        entry(3, "oak", STUDIO),
    ];
    let filing = json!({"kind":"grant","grant":{"records":records}});
    let card = Scratch::new();
    let id = card.file(filing.clone());
    answer(&card, &id, &filing, "approve");
    let permission = format!("{PACKAGE} · Can send: Send an email");
    let expected = pairs([
        ("{agent:agent-cedar}", permission.as_str()),
        ("{agent:agent-birch}", permission.as_str()),
        ("Computers", &computer(LAPTOP)),
        ("{agent:agent-oak}", permission.as_str()),
        ("Computers", &computer(STUDIO)),
    ]);
    assert_eq!(card.entry(&id)["details"], expected);

    let approved = card
        .db()
        .get_owned_inputs(&identity().owner, &id, 1002)
        .unwrap();
    let records: Vec<_> = approved
        .batch_grant_containers
        .unwrap()
        .iter()
        .map(|entry| {
            let bytes = URL_SAFE_NO_PAD.decode(&entry.container_b64url).unwrap();
            cingulate_decode::SignedRecord::decode(&bytes).unwrap()
        })
        .collect();
    let page = Scratch::new();
    page.db()
        .publish_records(
            &records,
            "containers_b64url",
            1002,
            HistoryPerson::default(),
            |_| None,
            |_, _| None,
        )
        .unwrap();
    assert_eq!(page.rows()[0].4["details"], expected);
}

/// Every string of a card that must not get into its entry, by member name.
fn secrets_of(value: &Value, found: &mut Vec<String>) {
    const MEMBERS: [&str; 19] = [
        "source",
        "script",
        "manifest_json",
        "manifest",
        "explanation",
        "statement_b64url",
        "statement_sha256",
        "record_b64url",
        "payload_b64url",
        "envelope_b64url",
        "envelope_sha256",
        "signature_b64url",
        "signatureB64url",
        "statement",
        "code_hash",
        "args_digest",
        "plan_digest",
        "picks_digest",
        "preview",
    ];
    fn strings(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::String(text) if text.len() > 9 => found.push(text.clone()),
            Value::Array(items) => items.iter().for_each(|item| strings(item, found)),
            Value::Object(members) => members.values().for_each(|item| strings(item, found)),
            _ => {}
        }
    }
    match value {
        Value::Array(items) => items.iter().for_each(|item| secrets_of(item, found)),
        Value::Object(members) => {
            for (key, value) in members {
                if MEMBERS.contains(&key.as_str()) {
                    strings(value, found);
                }
                secrets_of(value, found);
            }
        }
        _ => {}
    }
}

#[test]
fn every_kind_of_card_says_what_it_asked_for() {
    let mut kinds = std::collections::BTreeSet::new();
    let mut wrong = Vec::new();
    for case in cases() {
        let f = Scratch::new();
        let params = sample(case.file, case.pointer);
        let id = f.file(params.clone());
        let card = f.db().get_phone(&id, 1001).unwrap().unwrap();
        let choice = case.choice;
        let answered = answer(&f, &id, &params, choice);
        assert!(
            matches!(answered, AnswerOutcome::Answered(_)),
            "{}: {answered:?}",
            case.file
        );
        kinds.insert(card.request.kind.clone());

        let entry = f.entry(&id);
        super::completeness::assert_complete(
            &entry,
            card.request
                .capabilities
                .as_ref()
                .map_or(0, |capabilities| capabilities.rows.len()),
        );
        let history = f
            .db()
            .history(HistoryFilter::default(), None, 1)
            .unwrap()
            .entries
            .pop()
            .unwrap();
        let (mut agents, mut computers) = Default::default();
        history.collect_named(&mut agents, &mut computers);
        let localized = history.show(&HistoryNames {
            agents: agents.into_iter().map(|id| (id, "Cedar".into())).collect(),
            computers: computers
                .into_iter()
                .map(|id| (id, "Study".into()))
                .collect(),
            ..HistoryNames::default()
        });
        let no_words = if matches!(
            card.request.kind.as_str(),
            "consent" | "flow_install" | "flow_decision" | "package"
        ) && card.request.words.is_none()
        {
            Some("filer did not send words")
        } else {
            None
        };
        if let Some(reason) = no_words {
            assert!(
                localized.get("words").is_none(),
                "{reason} [{}] {localized:#}",
                case.file
            );
        } else {
            assert!(
                localized.get("words").is_some(),
                "{} {localized:#}",
                case.file
            );
            super::completeness::words_english::assert_entry(&localized, |_, _, _| None);
        }
        assert_eq!(entry["title"], card.request.title);
        assert_eq!(entry["prompt"], card.request.prompt);
        assert_eq!(entry["target"], json!(card.request.target));
        assert_eq!(entry["choice"]["id"], choice);
        assert!(entry["choice"]["label"].is_string());
        assert_eq!(entry["refused"], Value::Null);
        let shown = &f.shown()[0]["choice"];
        let duration = match choice {
            "grant:16161616161616161616161616161616" => Some(("hour", "Allowed for an hour")),
            "grant:24242424242424242424242424242424" => Some(("lasting", "Always allowed")),
            _ => None,
        };
        if let Some((duration, word)) = duration {
            assert_eq!(entry["choice"]["duration"], duration);
            assert_eq!(shown["answer"], word);
        }
        assert!(shown["answer"].is_string() && shown.get("duration").is_none());
        // Only these cards file permissions that the device signs.
        let signs = card.request.grant.is_some() || case.file.contains("flow-install-grants-v2");
        let standing = choice != "decline" && (signs || choice == "always_programs");
        assert_eq!(shown["standing"] == true, standing, "{}", case.file);
        let picked = if card.request.card_picks.is_some() {
            json!(["Volunteer calendar", "Garden Club"])
        } else {
            Value::Null
        };
        assert_eq!(entry["picked"], picked);
        // Collected, so that a failure lists every kind of card it is about.
        if entry["summary"] != case.summary || entry["details"] != case.details {
            wrong.push(format!("{} {choice}\n{entry:#}", case.file));
        }

        let stored = f.db().get_phone(&id, 1001).unwrap().unwrap();
        let mut secrets = vec![SIGNATURE.to_owned()];
        secrets_of(&serde_json::to_value(&stored).unwrap(), &mut secrets);
        let shown = json!(f.shown()).to_string();
        assert!(shown.contains(&id));
        for secret in secrets {
            assert!(
                !entry.to_string().contains(&secret) && !shown.contains(&secret),
                "{} has {secret:?} in its entry",
                case.file
            );
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    assert_eq!(kinds.iter().map(String::as_str).collect::<Vec<_>>(), {
        let mut all = CARD_KINDS.to_vec();
        // Recovery transfers require a named reader; their history is tested with that route.
        all.retain(|kind| *kind != "vault_recovery_transfer");
        all.sort_unstable();
        all
    });
}

#[test]
fn saved_secrets_and_signed_permissions_keep_their_fact_values() {
    let f = Scratch::new();
    for (file, pointer, choice, summary, row) in [
        (
            "local-secret-cards-served-v1.3/sudo-vault-request.json",
            "",
            "allow",
            json!({"c":"use_secret_for_sudo","v":{"secret":"sudo"}}),
            json!({"p":[{"c":"sudo_on","v":{"computer":{"id":"fed-computer:22222222222222222222222222222222"}}}]}),
        ),
        (
            "local-secret-cards-served-v1.3/ssh-vault-request.json",
            "",
            "allow",
            json!({"c":"use_secret_for_ssh","v":{"secret":"signing:local-use-vector","user":"alice","host":"127.0.0.1"}}),
            json!({"p":[{"c":"ssh_for","v":{"user":"alice","host":"127.0.0.1","port":22}}]}),
        ),
        (
            "secret-sign-in-v1/worker-card.json",
            "/paired-phone/file/params",
            "allow",
            json!({"c":"sign_in_with","v":{"secret":"example-login","places":["login.example.test"]}}),
            json!({"p":[{"c":"sign_in"},{"c":"sent_to","v":{"places":["https://login.example.test"]}}]}),
        ),
        (
            "grant-card-v2/cases.json",
            "/cases/1/file/params",
            "approve",
            json!({"c":"permissions","v":{"count":2,"fonsos":1,"computers":[
                {"id":"10000000000000000000000000000000"},{"id":"20000000000000000000000000000000"},
            ]}}),
            json!({"l":{"c":"holder_fonso","v":{"fonso":{"id":"agent-example"}}},"p":[
                {"c":"subject","v":{"kind":"bot","subject":{"id":"github_app:20418"},"place":"in",
                    "resource":{"kind":"repository","id":"github:example-org/repo-00","name":"example-org/repo-00"}}},
                {"c":"can_read","v":{"what":[{"id":"github.group.read","name":"Read"},{"id":"github.checks.read","name":"Read check runs"}]}},
                {"c":"can_change","v":{"what":[{"id":"github.group.change","name":"Change"}]}},
                {"c":"can_send","v":{"what":[{"id":"github.group.send","name":"Send"}]}},
            ]}),
        ),
        (
            "grant-card-secrets-v1/cases.json",
            "/cases/0/file/params",
            "decline",
            json!({"c":"one_permission"}),
            json!({"l":{"c":"holder_automation","v":{"automation":"daily-fetch"}},"p":[
                {"c":"subject","v":{"kind":"secret","subject":{"id":"github-token","name":"github-token"}}},
                {"c":"can_send","v":{"what":[{"id":"use","name":"Use this secret"}]}},
                {"c":"sent_to","v":{"places":["api.github.com/repos"]}},
                {"c":"methods","v":{"methods":["GET","POST"]}},
                {"c":"automation_version","v":{"version":7,"computer":{"id":"10000000000000000000000000000000"}}},
            ]}),
        ),
    ] {
        let params = sample(file, pointer);
        let id = f.file(params.clone());
        answer(&f, &id, &params, choice);
        let entry = f.entry(&id);
        assert_eq!(entry["said"]["summary"], summary, "{file}");
        assert_eq!(entry["said"]["details"][0], row, "{file}");
        assert!(!entry["said"].to_string().contains("{agent:"), "{file}");
        assert!(!entry["said"].to_string().contains("{computer:"), "{file}");
    }
}

/// The history outlives the card, so it names what was changed and keeps no value,
/// neither the plan's nor the one in words.
#[test]
fn a_settings_card_with_texts_names_its_settings_without_their_values() {
    let change = |module: &str, path: &str| {
        json!({"module_id":module,"path":path,"old":"plan-old","new":"plan-new",
            "old_source":"user","new_source":"user","apply":"live"})
    };
    let text = |module: &str, name: &str, path: &str, title: &str| {
        json!({"module_id":module,"module_name":name,"path":path,"title":title,
            "from":"text-from","to":"text-to"})
    };
    let mut filing = sample("config-plan-files-v1/phone-approve.json", "/filing/params");
    let plan = filing["config_plan"].as_object_mut().unwrap();
    plan.retain(|member, _| {
        ["plan_digest", "base_revision", "apply", "files"].contains(&member.as_str())
    });
    plan["files"].as_array_mut().unwrap().drain(1..);
    let mut threads = change("example-module", "/threads");
    threads["project_id"] = json!("garden");
    plan.insert(
        "changes".into(),
        json!([
            change("example-module", "/wait"),
            threads,
            change("other-module", "/mode")
        ]),
    );
    plan.insert(
        "policy_changes".into(),
        json!([{"kind":"declaration","module_id":"example-module","old":null,
            "new":{"read":true},"reason":"Allow project reads"}]),
    );
    let plain = filing.clone();
    let mut threads = text("example-module", "Example Tools", "/threads", "Threads");
    threads["project_id"] = json!("garden");
    filing["field_texts"] = json!([
        text("example-module", "Example Tools", "/wait", "Waiting time"),
        threads,
        text("other-module", "Other Tools", "/mode", "Mode"),
    ]);

    const FILE: (&str, &str) = (
        "Settings file",
        "Change .cortexkit/example-module.jsonc in /home/example/repos/project",
    );
    for (params, summary, details) in [
        (
            filing,
            "Change settings of Example Tools, Other Tools",
            pairs([
                ("Setting", "Example Tools: Waiting time"),
                ("Setting", "Example Tools: Threads (project garden)"),
                ("Setting", "Other Tools: Mode"),
                ("Setting", "Example Tools: what the module declares"),
                FILE,
            ]),
        ),
        (
            plain,
            "Change settings of example-module, other-module",
            pairs([
                ("Setting", "example-module: /wait"),
                ("Setting", "example-module: /threads (project garden)"),
                ("Setting", "other-module: /mode"),
                ("Setting", "example-module: what the module declares"),
                FILE,
            ]),
        ),
    ] {
        let f = Scratch::new();
        let id = f.file(params.clone());
        answer(&f, &id, &params, "approve");
        let entry = f.entry(&id);
        assert_eq!(entry["summary"], summary);
        assert_eq!(entry["details"], details);
        super::completeness::assert_complete(&entry, 0);
        let (example, other, title) = if params.get("field_texts").is_some() {
            (
                json!({"id":"example-module","name":"Example Tools"}),
                json!({"id":"other-module","name":"Other Tools"}),
                Some("Threads"),
            )
        } else {
            (
                json!({"id":"example-module"}),
                json!({"id":"other-module"}),
                None,
            )
        };
        assert_eq!(
            entry["said"]["summary"],
            json!({"c":"change_settings","v":{"modules":[example,other]}})
        );
        let mut values = json!({"module":example,"path":"/threads","project":"garden"});
        if let Some(title) = title {
            values["title"] = json!(title);
        }
        assert_eq!(
            entry["said"]["details"][1],
            json!({"l":{"c":"setting"},"p":[{"c":"setting","v":values}]})
        );
        let kept = format!("{entry}{}", json!(f.shown()));
        for value in ["plan-old", "plan-new", "text-from", "text-to"] {
            assert!(!kept.contains(value), "{value} in {kept}");
        }
    }
}

#[test]
fn settings_file_operations_and_program_changes_keep_distinct_codes() {
    let f = Scratch::new();
    let params = sample("config-plan-files-v1/phone-approve.json", "/filing/params");
    let id = f.file(params.clone());
    answer(&f, &id, &params, "approve");
    let entry = f.entry(&id);
    assert_eq!(entry["said"]["details"].as_array().unwrap()[3..], json!([
        {"l":{"c":"settings_file"},"p":[{"c":"file_changes","v":{"file":".cortexkit/example-module.jsonc","folder":"/home/example/repos/project"}}]},
        {"l":{"c":"settings_file"},"p":[{"c":"file_accepted","v":{"file":".cortexkit/example-module.jsonc","folder":"/home/example/repos"}}]},
        {"l":{"c":"settings_file"},"p":[{"c":"file_deletion_accepted","v":{"file":".cortexkit/another-module.jsonc","folder":"/home/example/repos/project"}}]},
    ]).as_array().unwrap()[..]);
    for file in [
        "config-plan-v2/change-all-sections.json",
        "config-plan-v2/layer-file-only.json",
    ] {
        let params = sample(file, "/params");
        let id = f.file(params.clone());
        answer(&f, &id, &params, "approve");
        super::completeness::assert_complete(&f.entry(&id), 0);
    }
    for (file, phrase) in [
        (
            "config-plan-v4/flag-only.json",
            json!({"c":"program_changed","v":{"module":{"id":"example-module"}}}),
        ),
        (
            "config-plan-v4/program-only.json",
            json!({"c":"program","v":{"module":{"id":"example-module"},"program":"bin/tool"}}),
        ),
    ] {
        let params = sample(file, "/params");
        let id = f.file(params.clone());
        answer(&f, &id, &params, "approve");
        let entry = f.entry(&id);
        assert_eq!(
            entry["said"]["details"],
            json!([{"l":{"c":"setting"},"p":[phrase]}]),
            "{file}"
        );
        super::completeness::assert_complete(&entry, 0);
    }
}

/// The recorded statement of one secret, with changed members.
fn secret(change: impl FnOnce(&mut Value)) -> Value {
    let filing = sample("secret-use-approval-v1/filer-request.json", "/params");
    let bytes = URL_SAFE_NO_PAD
        .decode(
            filing["secret_use"]["items"][0]["statement_b64url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    change(&mut statement);
    json!({"request_id":statement["request_id"],
        "statement_b64url":URL_SAFE_NO_PAD.encode(statement.to_string())})
}

#[test]
fn a_saved_key_for_another_port_says_so() {
    let f = Scratch::new();
    let item = secret(|statement| statement["use"]["port"] = json!(8443));
    let id = f.file(json!({"kind":"secret_use","secret_use":{"items":[item]}}));
    f.answer(&id, "decline", 1001).unwrap();
    let entry = f.entry(&id);
    assert_eq!(entry["summary"], "Use \"key\" for x.test:8443");
    assert_eq!(
        entry["said"],
        json!({
            "summary":{"c":"use_secret","v":{"secret":"key","places":["x.test:8443"]}},
            "details":[{"p":[{"c":"sent_to","v":{"places":["x.test:8443/repos/a"]}}]}],
        })
    );
    assert_eq!(
        entry["details"],
        pairs([("key", "Sent only to x.test:8443/repos/a")])
    );
}

#[test]
fn what_was_not_allowed_is_listed_apart() {
    let f = Scratch::new();
    let items = json!([
        secret(|_| {}),
        secret(|statement| {
            statement["request_id"] = json!("01HF7YAT000000000000000002");
            statement["secret"]["name"] = json!("spare\u{202e}\n key");
            statement["use"]["host"] = json!("y.test");
        }),
    ]);
    let filing = json!({"kind":"secret_use","secret_use":{"items":items}});
    let asked = pairs([
        ("key", "Sent only to x.test/repos/a"),
        ("spare\u{fffd}\u{fffd} key", "Sent only to y.test/repos/a"),
    ]);

    let allow = |filing: &Value, allowed: &[usize]| {
        let id = f.file(filing.clone());
        let items = &filing["secret_use"]["items"];
        let hash = |item: &Value| {
            let bytes = URL_SAFE_NO_PAD
                .decode(item["statement_b64url"].as_str().unwrap())
                .unwrap();
            format!("{:x}", Sha256::digest(bytes))
        };
        let chosen: Vec<_> = allowed
            .iter()
            .map(|index| {
                let item = &items[*index];
                json!({"request_id":item["request_id"],"statement_sha256":hash(item)})
            })
            .collect();
        let envelope = json!({"v":"ck-secret-use-envelope/v1","items":chosen,"decision":"allow",
            "duration":"session","grant_expires_at_ms":2000,"device_fingerprint":PHONE,
            "issued_at_ms":1000})
        .to_string();
        let envelope = URL_SAFE_NO_PAD.encode(envelope);
        let provenance = AnswerProvenance {
            device: Some(PHONE),
            surface: None,
        };
        f.db()
            .answer_with_card_picks(
                &id,
                "allow",
                provenance,
                Some(&envelope),
                None,
                CardPicksAnswer::default(),
                1001,
            )
            .unwrap();
        let entry = f.entry(&id);
        // The next card needs the same request ids.
        f.sql("DELETE FROM secret_use_requests");
        assert_eq!(entry["summary"], "Use 2 saved secrets");
        assert!(!entry.to_string().contains(&envelope));
        entry
    };
    let how_long = json!({"label":"How long","value":"For a day"});
    let some = allow(&filing, &[1]);
    super::completeness::assert_complete(&some, 0);
    assert_eq!(some["details"], json!([asked[1], how_long]));
    assert_eq!(some["refused"], json!([asked[0]]));
    assert_eq!(some["choice"]["duration"], "session");
    let all = allow(&filing, &[0, 1]);
    super::completeness::assert_complete(&all, 0);
    assert_eq!(all["details"], json!([asked[0], asked[1], how_long]));
    assert_eq!(all["refused"], Value::Null);

    // Keeping even the allowed item's label would exceed the whole entry.
    let mut large = filing.clone();
    large["secret_use"]["items"][0] = secret(|statement| {
        statement["secret"]["name"] = json!("x".repeat(LONGEST_ENTRY));
    });
    let shortened = allow(&large, &[0]);
    assert_eq!(shortened["shortened"], true);
    assert!(shortened.get("refused").is_none());
    let shown = f.shown();
    assert_eq!(shown[0]["choice"]["answer"], "Allowed in part");
    assert!(shown[0]["choice"].get("partial").is_none());
    assert_eq!(shown[1]["choice"]["answer"], "Allowed for a day");

    let declined = f.file(filing.clone());
    f.answer(&declined, "decline", 1001).unwrap();
    let declined = f.entry(&declined);
    assert_eq!(declined["details"], asked);
    assert_eq!(declined["refused"], Value::Null);
}

#[test]
fn what_a_person_typed_and_read_is_never_in_an_entry() {
    let f = Scratch::new();
    let mut card = consent();
    card["inputs"] = json!([{"kind":"sealed_text","id":"password","label":"Password",
        "max_bytes":64,"hpke":{"suite":cingulate_decode::SEALED_TEXT_SUITE,
        "public_key":URL_SAFE_NO_PAD.encode([9; 32])}}]);
    card["preview"] = json!({"label":"The letter","text":"Dear Juniper, the stored text."});
    let typed = f.file(card);
    let sealed = json!([{"id":"password","enc":URL_SAFE_NO_PAD.encode([42; 32]),
        "ciphertext":URL_SAFE_NO_PAD.encode([43; 37])}]);
    f.db()
        .answer_with_card_picks(
            &typed,
            "allow_once",
            AnswerProvenance::default(),
            None,
            Some(&sealed),
            CardPicksAnswer::default(),
            1001,
        )
        .unwrap();

    let filing = sample("transient-preview-v1/phone.json", "/file/params");
    let shown = filing["transient_preview"]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    let (request, preview) = ConsentRequest::decode_filing(filing).unwrap();
    assert!(preview.is_some() && shown.len() > 9);
    let digest = request.preview_digest.clone().unwrap();
    let read = f
        .db()
        .create(&identity(), request, 1000)
        .unwrap()
        .record
        .elicitation_id;
    f.answer(&read, "create_once", 1001).unwrap();

    let entries: Vec<_> = f.rows().into_iter().map(|row| row.4).collect();
    let served = f.shown();
    assert_eq!((entries.len(), served.len()), (2, 2));
    let shown = serde_json::to_string(&shown).unwrap();
    for entry in entries.into_iter().chain(served) {
        for never in [
            sealed[0]["enc"].as_str().unwrap(),
            sealed[0]["ciphertext"].as_str().unwrap(),
            "The letter",
            "Dear Juniper",
            shown.trim_matches('"'),
            &digest,
            "Password",
        ] {
            assert!(!entry.to_string().contains(never), "{never}: {entry}");
        }
    }
}

/// Characters in a folder's name can make it look like another name.
#[test]
fn hidden_characters_are_replaced() {
    let f = Scratch::new();
    let mut card = sample(
        "sandbox-escape-v1/always.json",
        "/file-with-worktrees/params",
    );
    card["sandbox_escape"]["cwd"] = json!("/a\u{202e}b\nc");
    card["sandbox_escape"]["reason"] = json!("Look\u{200b}up");
    card["sandbox_escape"]["always_programs"]["programs"] = json!(["/bin/x\u{2066}y"]);
    let mut owner = identity();
    owner.subject.label = "Ce\u{202e}dar".into();
    owner.subject.federated = Some(json!({"peer_name":"Ju\u{2066}niper","claim":null}));
    let request = ConsentRequest::decode(card).unwrap();
    let id = f
        .db()
        .create(&owner, request, 1000)
        .unwrap()
        .record
        .elicitation_id;
    let worktrees = json!(false);
    let answer = CardPicksAnswer {
        include_worktrees: Some(&worktrees),
        ..CardPicksAnswer::default()
    };
    let choice = "always_programs";
    f.db()
        .answer_with_card_picks(
            &id,
            choice,
            AnswerProvenance::default(),
            None,
            None,
            answer,
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["details"].as_array().unwrap()[1..],
        *pairs([
            ("Folder", "/a\u{fffd}b\u{fffd}c"),
            ("What for", "Look\u{fffd}up"),
            ("Always allowed programs", "/bin/x\u{fffd}y"),
            ("Project", "/example/orchard"),
        ])
        .as_array()
        .unwrap()
    );
    assert_eq!(entry["subject"]["label"], "Ce\u{fffd}dar");
    assert_eq!(
        entry["subject"]["federated"],
        json!({"peer_name":"Ju\u{fffd}niper"})
    );
}
