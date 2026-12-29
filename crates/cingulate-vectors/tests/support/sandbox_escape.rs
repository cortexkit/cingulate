use std::{
    collections::BTreeMap,
    fs,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use ck_cingulate::{
    PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver, Stamp,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::ScopeKind,
    BindIdentity, Principal, RouteTarget,
};

use crate::support::{self, worker, Fixture};

pub const CORPUS: &str = "sandbox-escape-v1";
pub const WORKER_TITLE_CORPUS: &str = "sandbox-escape-worker-title-v1";
pub const MASON: &str =
    include_str!("../../../ck-cingulate/tests/fixtures/worker-describe-v1/mason.json");
pub const FEATURE: &str = "sandbox-escape-approval";
pub const ALWAYS_FEATURE: &str = "sandbox-escape-always";
pub const AGENT: &str = "agent-lark";
pub const DEVICE: &str = "48ec112eb467c1045fbd00e05cc64f67";
pub const NOW: i64 = 1_800_000_000_000;
pub const EXPIRY: i64 = NOW + 600_000;

pub struct LarkResolver;

#[async_trait]
impl Resolver for LarkResolver {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        assert_eq!(agent, AGENT);
        Ok(Some(ResolvedAgent {
            name: Some("Lark".into()),
            retired: false,
        }))
    }
}

pub async fn fixture() -> Fixture {
    let f = Fixture::open_with_resolver(
        None,
        cingulate_store::CHANGE_LOG_ROWS,
        Arc::new(LarkResolver),
    )
    .await;
    f.clock.set(NOW);
    f
}

pub fn filer(module: &str) -> Stamp {
    let mut stamp = worker::stamp(module, ScopeKind::Head);
    stamp.scope.as_mut().unwrap().attributes.agent_id = Some(AGENT.into());
    stamp.carried_agent_id = AGENT.into();
    stamp
}

pub fn from_worker() -> Stamp {
    let mut stamp = worker::stamp("aft", ScopeKind::Worker);
    stamp.scope.as_mut().unwrap().attributes.on_behalf_of_agent = Some(AGENT.into());
    stamp
}

pub struct WorkerDescribe {
    request: Value,
    reply: Option<Value>,
    calls: AtomicUsize,
}

impl WorkerDescribe {
    pub fn install(f: &Fixture, sample: &Value, reply: Option<Value>) -> (Stamp, Arc<Self>) {
        let mut scope = from_worker().scope.unwrap();
        scope.scope_ref = sample["request"]["params"]["scope_ref"]
            .as_str()
            .unwrap()
            .into();
        let stamp =
            Stamp::from_bind(&bind("test-harness", worker::principal("aft")).with_scope(scope));
        let stub = Arc::new(Self {
            request: sample["request"].clone(),
            reply,
            calls: AtomicUsize::new(0),
        });
        f.handler.set_permissions_runtime(stub.clone());
        (stamp, stub)
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl PermissionsRuntime for WorkerDescribe {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        panic!("a worker title lookup should not read the catalog")
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!(module, "prefrontal");
        assert_eq!(json!({"method":method,"params":params}), self.request);
        self.calls.fetch_add(1, Ordering::Relaxed);
        match &self.reply {
            Some(reply) if reply["code"].is_string() => Err(PermissionsCallError::Refused(
                reply["code"].as_str().unwrap().into(),
            )),
            Some(reply) => Ok(reply["result"].clone()),
            None => std::future::pending().await,
        }
    }
}

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "untrusted-session"),
    )
    .with_principal(principal)
}

fn phone_bind() -> RouteBindRequest {
    bind(
        &format!("fed-phone:{DEVICE}"),
        worker::principal("callosum"),
    )
}

pub fn phone() -> Stamp {
    Stamp::from_bind(&phone_bind())
}

pub fn production_phone() -> Stamp {
    Stamp::from_bind(
        &phone_bind().with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
    )
}

pub fn desktop() -> Stamp {
    Stamp::from_bind(&bind("example-desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("example-desktop", 4))),
    ))
}

pub fn filing(call_key: &str) -> Value {
    json!({"kind":"sandbox_escape", "sandbox_escape":{
        "call_key":call_key,
        "command":"  printf '%s\\n' 'Garden inventory'\n\tprintf '%s\\n' 'End of example'  ",
        "cwd":"/example/orchard",
        "shell":"/example/bin/sh",
        "escapes_level":"standard",
        "background":true,
        "reason":"Show the inventory report in the example folder.",
        "expires_in_ms":600_000
    }})
}

pub fn invalid_filing(field: &str, value: Value) -> Value {
    let mut filing = filing("invalid-example");
    filing["sandbox_escape"][field] = value;
    filing
}

pub fn get(id: &str) -> Value {
    json!({"elicitationId":id,"clientFeatures":[FEATURE]})
}

pub fn answer(id: &str, choice: &str) -> Value {
    let mut params = get(id);
    params["choiceId"] = json!(choice);
    params
}

pub fn always_filing(call_key: &str, with_worktrees: bool) -> Value {
    let mut request = filing(call_key);
    let mut always = json!({
        "project_root": "/example/orchard",
        "programs": ["/example/bin/inventory", "/example/bin/report"]
    });
    if with_worktrees {
        always["worktrees"] = json!(["/example/orchard-spring", "/example/orchard-autumn"]);
    }
    request["sandbox_escape"]["always_programs"] = always;
    request
}

pub fn always_get(id: &str) -> Value {
    json!({"elicitationId":id,"clientFeatures":[FEATURE,ALWAYS_FEATURE]})
}

pub fn always_answer(id: &str, include: Option<Value>) -> Value {
    let mut params = always_get(id);
    params["choiceId"] = json!("always_programs");
    if let Some(include) = include {
        params["includeWorktrees"] = include;
    }
    params
}

pub fn invalid_always_filings() -> Vec<(&'static str, &'static str, Value)> {
    let mut cases = vec![(
        "null-always-programs",
        "always_programs",
        invalid_filing("always_programs", Value::Null),
    )];
    for (name, field, invalid) in [
        ("unknown-always-field", "extra", json!(true)),
        (
            "relative-project-root",
            "project_root",
            json!("example/orchard"),
        ),
        (
            "nul-project-root",
            "project_root",
            json!("/example/\0orchard"),
        ),
        ("wrong-project-root-type", "project_root", json!(false)),
        ("empty-programs", "programs", json!([])),
        (
            "too-many-programs",
            "programs",
            json!((0..33)
                .map(|i| format!("/bin/tool-{i:02}"))
                .collect::<Vec<_>>()),
        ),
        ("unsorted-programs", "programs", json!(["/bin/b", "/bin/a"])),
        (
            "duplicate-programs",
            "programs",
            json!(["/bin/a", "/bin/a"]),
        ),
        ("relative-program", "programs", json!(["bin/tool"])),
        ("nul-program", "programs", json!(["/bin/\0tool"])),
        ("non-string-program", "programs", json!([1])),
        (
            "long-program",
            "programs",
            json!([format!("/{}", "é".repeat(512))]),
        ),
        ("empty-worktrees", "worktrees", json!([])),
        (
            "too-many-worktrees",
            "worktrees",
            json!((0..33)
                .map(|i| format!("/trees/tree-{i:02}"))
                .collect::<Vec<_>>()),
        ),
        (
            "duplicate-worktrees",
            "worktrees",
            json!(["/tree", "/tree"]),
        ),
        ("relative-worktree", "worktrees", json!(["tree"])),
        ("nul-worktree", "worktrees", json!(["/tr\0ee"])),
        ("root-as-worktree", "worktrees", json!(["/example/orchard"])),
        ("null-worktrees", "worktrees", Value::Null),
    ] {
        let mut filing = always_filing(name, false);
        filing["sandbox_escape"]["always_programs"][field] = invalid;
        cases.push((
            name,
            if field == "extra" {
                "always_programs"
            } else {
                field
            },
            filing,
        ));
    }
    cases
}

async fn capture(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":crate::support::historical_reply(result)}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

pub async fn cases() -> Value {
    let f = fixture().await;
    let aft = filer("aft");
    let worker = from_worker();
    let phone = phone();
    let file = capture(&f, &worker, "consent.request", filing("sample-worker")).await;
    let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let mut cases = BTreeMap::new();
    cases.insert(
        "phone-get",
        capture(&f, &phone, "consent.get", get(id)).await,
    );
    cases.insert(
        "desktop-get",
        capture(&f, &desktop(), "consent.get", get(id)).await,
    );
    cases.insert(
        "desktop-answer-refused",
        capture(&f, &desktop(), "consent.answer", answer(id, "run_once")).await,
    );
    cases.insert(
        "head-answer-refused",
        capture(&f, &aft, "consent.answer", answer(id, "run_once")).await,
    );
    cases.insert(
        "unsupported-get",
        capture(&f, &phone, "consent.get", json!({"elicitationId":id})).await,
    );
    cases.insert(
        "unverified-run-once-refused",
        capture(&f, &phone, "consent.answer", answer(id, "run_once")).await,
    );
    cases.insert(
        "run-once",
        capture(
            &f,
            &production_phone(),
            "consent.answer",
            answer(id, "run_once"),
        )
        .await,
    );
    cases.insert(
        "replay",
        capture(&f, &worker, "consent.request", filing("sample-worker")).await,
    );
    cases.insert(
        "report-execution",
        capture(
            &f,
            &worker,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"}),
        )
        .await,
    );
    cases.insert("file-worker", file);

    for (name, field, value) in [
        ("unknown-key", "agent_id", json!("untrusted-agent")),
        ("long-command", "command", json!("x".repeat(2001))),
        (
            "control-character",
            "command",
            json!("printf example\u{001b}"),
        ),
        ("text-direction", "command", json!("printf example\u{202e}")),
        ("relative-cwd", "cwd", json!("example/orchard")),
        ("long-expiry", "expires_in_ms", json!(600_001)),
    ] {
        cases.insert(
            name,
            capture(&f, &aft, "consent.request", invalid_filing(field, value)).await,
        );
    }
    cases.insert(
        "wrong-filer",
        capture(
            &f,
            &filer("broca"),
            "consent.request",
            filing("wrong-filer"),
        )
        .await,
    );
    let mut missing_agent = filer("aft");
    missing_agent.scope = None;
    cases.insert(
        "missing-agent-stamp",
        capture(&f, &missing_agent, "consent.request", filing("no-stamp")).await,
    );

    let declined = f.request(&aft, filing("sample-decline")).await;
    cases.insert(
        "decline",
        capture(&f, &phone, "consent.answer", answer(&declined, "decline")).await,
    );
    let withdrawn = f.request(&aft, filing("sample-withdraw")).await;
    cases.insert(
        "withdraw",
        capture(
            &f,
            &aft,
            "consent.withdraw",
            json!({"elicitation_id":withdrawn}),
        )
        .await,
    );
    let expired = f.request(&aft, filing("sample-expire")).await;
    f.clock.set(EXPIRY);
    cases.insert(
        "answer-at-expiry",
        capture(
            &f,
            &production_phone(),
            "consent.answer",
            answer(&expired, "run_once"),
        )
        .await,
    );
    cases.insert(
        "requester-expired",
        capture(
            &f,
            &aft,
            "consent.await",
            json!({"elicitation_id":expired,"timeout_ms":0}),
        )
        .await,
    );
    json!(cases)
}

pub async fn always_cases() -> Value {
    let f = fixture().await;
    let aft = filer("aft");
    let phone = production_phone();
    let mut cases = BTreeMap::new();
    for (name, _, filing) in invalid_always_filings() {
        cases.insert(name, capture(&f, &aft, "consent.request", filing).await);
    }

    let with_worktrees = capture(
        &f,
        &aft,
        "consent.request",
        always_filing("with-worktrees", true),
    )
    .await;
    let id = with_worktrees["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    cases.insert(
        "get-with-feature",
        capture(&f, &phone, "consent.get", always_get(id)).await,
    );
    cases.insert(
        "get-without-feature",
        capture(&f, &phone, "consent.get", get(id)).await,
    );

    let mut unsupported = always_answer(id, Some(json!(true)));
    unsupported["clientFeatures"] = json!([FEATURE]);
    let mut run_once = answer(id, "run_once");
    run_once["includeWorktrees"] = json!(false);
    let mut decline = answer(id, "decline");
    decline["includeWorktrees"] = json!(true);
    for (name, params) in [
        ("answer-without-feature", unsupported),
        ("answer-without-checkbox", always_answer(id, None)),
        (
            "answer-with-non-boolean-checkbox",
            always_answer(id, Some(json!("true"))),
        ),
        ("run-once-with-checkbox", run_once),
        ("decline-with-checkbox", decline),
    ] {
        cases.insert(name, capture(&f, &phone, "consent.answer", params).await);
    }
    let approval = always_answer(id, Some(json!(true)));
    cases.insert(
        "unverified-phone-refused",
        capture(&f, &self::phone(), "consent.answer", approval.clone()).await,
    );
    cases.insert(
        "unapproved-desktop-refused",
        capture(&f, &desktop(), "consent.answer", approval.clone()).await,
    );
    cases.insert(
        "always-with-checkbox",
        capture(&f, &phone, "consent.answer", approval).await,
    );
    cases.insert(
        "requester-get",
        capture(&f, &aft, "consent.get", json!({"elicitation_id":id})).await,
    );
    cases.insert(
        "requester-answers",
        capture(&f, &aft, "consent.answers", json!({"since":0})).await,
    );
    cases.insert("file-with-worktrees", with_worktrees);

    let without_worktrees = capture(
        &f,
        &aft,
        "consent.request",
        always_filing("without-worktrees", false),
    )
    .await;
    let id = without_worktrees["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    cases.insert(
        "unexpected-checkbox",
        capture(
            &f,
            &phone,
            "consent.answer",
            always_answer(id, Some(json!(false))),
        )
        .await,
    );
    cases.insert(
        "always-without-checkbox",
        capture(&f, &phone, "consent.answer", always_answer(id, None)).await,
    );
    cases.insert("file-without-worktrees", without_worktrees);

    let no_option = f.request(&aft, filing("without-always-option")).await;
    cases.insert(
        "option-not-offered",
        capture(
            &f,
            &phone,
            "consent.answer",
            always_answer(&no_option, None),
        )
        .await,
    );
    let expiring = f
        .request(&aft, always_filing("expiring-always", false))
        .await;
    f.clock.set(EXPIRY);
    cases.insert(
        "always-at-expiry",
        capture(&f, &phone, "consent.answer", always_answer(&expiring, None)).await,
    );
    json!(cases)
}

/// A command that its filer couldn't read in full.
async fn partly_read_cases() -> Value {
    let f = fixture().await;
    let aft = filer("aft");
    let mut request = filing("sample-partly-read");
    request["sandbox_escape"]["partly_read"] = json!(true);
    let file = capture(&f, &aft, "consent.request", request).await;
    let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let phone_get = capture(&f, &production_phone(), "consent.get", get(id)).await;
    let desktop_get = capture(&f, &desktop(), "consent.get", get(id)).await;
    let own = json!({"elicitation_id":id});
    let requester_get = capture(&f, &aft, "consent.get", own).await;
    let mut both = always_filing("sample-partly-read-always", false);
    both["sandbox_escape"]["partly_read"] = json!(true);
    let both = capture(&f, &aft, "consent.request", both).await;
    json!({
        "file":file, "phone-get":phone_get, "desktop-get":desktop_get,
        "requester-get":requester_get, "with-always-programs-refused":both
    })
}

/// One program of a command asks, and the filer says what stays inside.
async fn command_note_cases() -> Value {
    let f = fixture().await;
    let aft = filer("aft");
    let mut request = filing("sample-command-note");
    request["sandbox_escape"]["command"] = json!("AWS_PROFILE=staging aws s3 ls");
    request["sandbox_escape"]["command_note"] = json!({
        "text":"Only this program runs outside the sandbox. The rest of the command stays inside.",
        "words":{"code":"only_this_program_runs_outside"},
    });
    let file = capture(&f, &aft, "consent.request", request.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
    let phone_get = capture(&f, &production_phone(), "consent.get", get(id)).await;
    let desktop_get = capture(&f, &desktop(), "consent.get", get(id)).await;
    let own = json!({"elicitation_id":id});
    let requester_get = capture(&f, &aft, "consent.get", own).await;
    let mut english = request.clone();
    english["sandbox_escape"]["call_key"] = json!("sample-command-note-in-english");
    let note = english["sandbox_escape"]["command_note"].as_object_mut();
    note.unwrap().remove("words");
    let id = f.request(&aft, english).await;
    let english_get = capture(&f, &production_phone(), "consent.get", get(&id)).await;
    request["sandbox_escape"]["call_key"] = json!("sample-command-note-partly-read");
    request["sandbox_escape"]["partly_read"] = json!(true);
    let both = capture(&f, &aft, "consent.request", request).await;
    json!({
        "file":file, "phone-get":phone_get, "desktop-get":desktop_get,
        "requester-get":requester_get, "note-without-words-phone-get":english_get,
        "with-partly-read-refused":both
    })
}

/// The filer leaves "Always allow" out and says why, alone and after another sentence.
async fn asked_each_time_cases() -> Value {
    let f = fixture().await;
    let aft = filer("aft");
    let why =
        "You're asked each time, because a Fonso could change a program that this command may start.";
    let code = json!({"code":"sandbox_escape_agent_writable"});
    let mut one = filing("sample-asked-each-time");
    one["sandbox_escape"]["command"] = json!("/bin/pwd");
    one["sandbox_escape"]["command_note"] = json!({"text":why,"words":code});
    let mut both = filing("sample-asked-each-time-one-program");
    both["sandbox_escape"]["command"] = json!("AWS_PROFILE=staging aws s3 ls");
    both["sandbox_escape"]["command_note"] = json!({
        "text":format!(
            "Only this program runs outside the sandbox. The rest of the command stays inside. {why}"
        ),
        "words":{"join":"sentences","of":[{"code":"only_this_program_runs_outside"},code]},
    });
    let mut cases = json!({});
    for (prefix, request) in [("", one), ("both-sentences-", both)] {
        let file = capture(&f, &aft, "consent.request", request).await;
        let id = file["reply"]["result"]["elicitation_id"].as_str().unwrap();
        for (name, stamp, params) in [
            ("phone-get", production_phone(), get(id)),
            ("desktop-get", desktop(), get(id)),
            ("requester-get", aft.clone(), json!({"elicitation_id":id})),
        ] {
            cases[format!("{prefix}{name}")] = capture(&f, &stamp, "consent.get", params).await;
        }
        cases[format!("{prefix}file")] = file;
    }
    cases
}

fn bytes(value: &Value) -> Vec<u8> {
    let mut out = serde_json::to_vec_pretty(value).unwrap();
    out.push(b'\n');
    out
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let root = support::corpus(CORPUS);
    with_sums(BTreeMap::from([
        ("README.md", fs::read(root.join("README.md")).unwrap()),
        ("cases.json", bytes(&cases().await)),
        ("always.json", bytes(&always_cases().await)),
        ("partly-read.json", bytes(&partly_read_cases().await)),
        ("command-note.json", bytes(&command_note_cases().await)),
        (
            "asked-each-time.json",
            bytes(&asked_each_time_cases().await),
        ),
        (
            "development.json",
            // This sample documents the removed development route. The pinned
            // manifest checks its bytes; only cases.json is replayed.
            fs::read(root.join("development.json")).unwrap(),
        ),
    ]))
}

pub async fn generate_worker_title() -> BTreeMap<&'static str, Vec<u8>> {
    let f = fixture().await;
    let sample: Value = serde_json::from_str(MASON).unwrap();
    let (worker, describe) = WorkerDescribe::install(&f, &sample, Some(sample["reply"].clone()));
    let id = f.request(&worker, filing("sample-worker-title")).await;
    assert_eq!(describe.calls(), 1);
    let corpus = support::corpus(WORKER_TITLE_CORPUS);
    with_sums(BTreeMap::from([
        ("README.md", fs::read(corpus.join("README.md")).unwrap()),
        (
            "operator-get.json",
            bytes(&capture(&f, &phone(), "consent.get", get(&id)).await),
        ),
        (
            "requester-get.json",
            bytes(&capture(&f, &worker, "consent.get", json!({"elicitation_id":id})).await),
        ),
    ]))
}

fn with_sums(mut files: BTreeMap<&'static str, Vec<u8>>) -> BTreeMap<&'static str, Vec<u8>> {
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
