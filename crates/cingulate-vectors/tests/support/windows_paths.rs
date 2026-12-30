//! Served samples of cards whose paths are written as Windows writes them.

use std::collections::BTreeMap;

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use subc_client_rs::RouteBindRequest;
use subc_protocol::scope::ScopeKind;

use crate::support::{answer_routes, worker, Fixture, ANSWERED};

pub const CORPUS: &str = "windows-paths-v1";
const FILE: &str = r"C:\Users\zoe\report.txt";
const FOLDER: &str = r"C:\Users\zoe\garden";
const SHARED: &str = r"\\server\share\folder\a.txt";
const SHARED_TOO: &str = r"\\server\share\folder\b.txt";
const BASH: &str = r"C:\Program Files\Git\bin\bash.exe";

/// One filing for each line of the contract's list of refused forms.
const REFUSED: [(&str, &str); 14] = [
    ("relative", r"Users\zoe\report.txt"),
    ("drive_only", "C:"),
    ("relative_to_the_drives_folder", "C:report.txt"),
    ("lowercase_drive_letter", r"c:\Users\zoe\report.txt"),
    ("forward_slashes", "C:/Users/zoe/report.txt"),
    ("single_dot_part", r"C:\Users\zoe\.\report.txt"),
    ("double_dot_part", r"C:\Users\zoe\..\report.txt"),
    ("empty_part", r"C:\Users\\zoe\report.txt"),
    ("backslash_at_the_end", r"C:\Users\zoe\"),
    ("share_missing", r"\\server"),
    ("device", r"\\.\PhysicalDrive0"),
    ("device_without_checks", r"\\?\C:\Users\zoe\report.txt"),
    ("second_colon", r"C:\Users\zoe\report.txt:notes"),
    ("nul", "C:\\Users\\zoe\\report.txt\0"),
];

fn tool(operation: &str, paths: Value, pattern: &str) -> Value {
    json!({
        "kind": "tool_permission", "call_key": format!("windows-{operation}"),
        "tool": operation, "operation": operation, "paths": paths, "pattern": pattern,
        "reason": "Bring the garden report up to date.", "args_hash": "example-hash"
    })
}

fn command() -> Value {
    // A command names the one folder it runs in.
    let mut body = tool("exec", json!([FOLDER]), "wc *");
    body["command"] = json!("wc -l report.txt");
    body
}

fn sandbox() -> Value {
    json!({"kind": "sandbox_escape", "sandbox_escape": {
        "call_key": "windows-sandbox", "command": "make report",
        "cwd": FOLDER, "shell": BASH, "escapes_level": "standard",
        "background": false, "reason": "Build the garden report.", "expires_in_ms": 600_000,
        "always_programs": {
            "project_root": FOLDER,
            "programs": [r"C:\Program Files\Git\usr\bin\make.exe"],
            "worktrees": [r"C:\Users\zoe\garden-spring", r"\\server\share\garden"]
        }
    }})
}

struct Recorder {
    fixture: Fixture,
}

impl Recorder {
    async fn call(&self, route: &str, stamp: &Stamp, method: &str, params: Value) -> Value {
        let reply = match self.fixture.call(stamp, method, params.clone()).await {
            Ok(result) => json!({"result": result}),
            Err(error) => json!({"error": error}),
        };
        json!({"route": route, "method": method, "params": params, "reply": reply})
    }
}

/// File one card, read it on `route`, allow it there and read it back.
async fn walkthrough(filing: Value, route: &str, bind: RouteBindRequest, answer: Value) -> Value {
    let recorder = Recorder {
        fixture: Fixture::open(None).await,
    };
    let filer = worker::stamp("aft", ScopeKind::Head);
    let reader = Stamp::from_bind(&bind);
    let file = recorder
        .call("requester", &filer, "consent.request", filing.clone())
        .await;
    let id = file["reply"]["result"]["elicitation_id"].clone();
    assert!(id.is_string(), "{file}");

    let mut read = json!({"elicitationId": id});
    if filing["kind"] == "sandbox_escape" {
        read["clientFeatures"] = json!(["sandbox-escape-approval", "sandbox-escape-always"]);
    }
    let get = recorder
        .call(route, &reader, "consent.get", read.clone())
        .await;
    let card = &get["reply"]["result"];
    assert_eq!(card["state"], "pending", "{get}");
    // An app shows the paths as the filer wrote them.
    for (served, filed) in [("paths", "paths"), ("sandboxEscape", "sandbox_escape")] {
        assert_eq!(card[served], filing[filed]);
    }

    recorder.fixture.clock.set(ANSWERED);
    let mut params = read;
    for (key, value) in answer.as_object().unwrap() {
        params[key] = value.clone();
    }
    let answer = recorder
        .call(route, &reader, "consent.answer", params.clone())
        .await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    let requester_get = recorder
        .call(
            "requester",
            &filer,
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
    let settled = &requester_get["reply"]["result"];
    for filed in ["paths", "sandbox_escape"] {
        assert_eq!(settled[filed], filing[filed]);
    }
    json!({"file": file, "get": get, "answer": answer, "requester_get": requester_get})
}

async fn both_routes(filing: Value, phone: Value, desktop: Value) -> Value {
    json!({
        "phone":
            walkthrough(filing.clone(), "phone", answer_routes::phone_bind(), phone).await,
        "local_desktop":
            walkthrough(filing, "local_desktop", answer_routes::local_bind(), desktop).await,
    })
}

/// What the phone reads for a permission that covers a folder. The last pattern
/// mixes both ways to write a path, so it is shown as filed.
async fn covered_folders() -> Value {
    let recorder = Recorder {
        fixture: Fixture::open(None).await,
    };
    let filer = worker::stamp("aft", ScopeKind::Head);
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let mut recorded = serde_json::Map::new();
    for (name, pattern, label, covers) in [
        (
            "folder",
            r"C:\Users\zoe\garden\**",
            r"Always allow changes to everything in C:\Users\zoe\garden",
            None,
        ),
        (
            "whole_drive",
            r"C:\**",
            r"Always allow changes to everything in C:\",
            None,
        ),
        (
            "mixed_form",
            r"C:\Users\zoe\garden/**",
            "Always allow changes to everything under “Covers”",
            Some(r"C:\Users\zoe\garden/**"),
        ),
    ] {
        let mut filing = tool("write", json!([r"C:\Users\zoe\garden\plan.txt"]), pattern);
        filing["call_key"] = json!(name);
        let file = recorder
            .call("requester", &filer, "consent.request", filing)
            .await;
        let id = &file["reply"]["result"]["elicitation_id"];
        let get = recorder
            .call("phone", &phone, "consent.get", json!({"elicitationId": id}))
            .await;
        let card = &get["reply"]["result"];
        assert_eq!(card["options"][1]["label"], label);
        let facts = card["facts"].as_array().unwrap();
        assert_eq!(
            facts
                .iter()
                .find(|f| f["label"] == "Covers")
                .and_then(|f| f["value"].as_str()),
            covers
        );
        recorded.insert(name.into(), json!({"file": file, "get": get}));
    }
    recorded.into()
}

async fn refusals() -> Value {
    let recorder = Recorder {
        fixture: Fixture::open(None).await,
    };
    let filer = worker::stamp("aft", ScopeKind::Head);
    let mut recorded = serde_json::Map::new();
    for (name, path) in REFUSED {
        let refused = recorder
            .call(
                "requester",
                &filer,
                "consent.request",
                tool("read", json!([path]), "*"),
            )
            .await;
        assert_eq!(
            refused["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}"
        );
        recorded.insert(name.into(), refused);
    }
    recorded.into()
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let once = json!({"choiceId": "allow_once"});
    let files = [
        (
            "tool-read.json",
            both_routes(
                tool("read", json!([FILE]), FILE),
                once.clone(),
                once.clone(),
            )
            .await,
        ),
        (
            "tool-write.json",
            both_routes(
                tool(
                    "write",
                    json!([SHARED, SHARED_TOO]),
                    r"\\server\share\folder\*.txt",
                ),
                once.clone(),
                once.clone(),
            )
            .await,
        ),
        (
            "tool-exec.json",
            both_routes(command(), once.clone(), once).await,
        ),
        (
            "sandbox-escape.json",
            both_routes(
                sandbox(),
                json!({"choiceId": "always_programs", "includeWorktrees": true}),
                json!({"choiceId": "run_once"}),
            )
            .await,
        ),
        ("covered-folders.json", covered_folders().await),
        ("refusals.json", refusals().await),
    ];
    files
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name.into(), bytes)
        })
        .collect()
}
