use std::sync::Mutex;

use serde_json::Map;
use subc_client_rs::config::{ConfigLayerSnapshot, ConfigReviewRequest};
use subc_protocol::ErrorBody;

use super::*;
use crate::{
    AccessRuntime, ModuleHandler, NoticeResult, Options, ScopeLife, OPERATIONS, PAIRED_OPERATIONS,
};

fn handler() -> Handler {
    Handler::new(Options {
        sweep_timer: false,
        ..Options::default()
    })
}

fn view(effective: Value) -> ConfigView {
    let sources = [(PATH.to_owned(), Layer::User)].into();
    ConfigView::new(1, effective, sources, vec![], ConfigStatus::Active)
}

fn tap() -> ConfigView {
    view(json!({"card_check": "tap"}))
}

#[test]
fn the_declared_schema_is_the_one_the_service_accepts() {
    let schema = &declaration().schema;
    // Also checks the levels, the order of the values and the default.
    Schema::new(schema.clone()).unwrap();
    assert_eq!(schema["title"], "Approvals");
    let setting = &schema["properties"][MEMBER];
    assert_eq!(setting["default"], "tap");
    assert_eq!(setting["x-ck-apply"], "live");
    assert_eq!(setting["x-ck-layers"], json!(["user"]));
    assert_eq!(setting["x-ck-ordering"], json!(["tap", "tap_and_check"]));
    let levels = ["open", "balanced", "careful", "locked"]
        .map(|level| setting["x-ck-safety"][level]["value"].clone());
    assert_eq!(levels, ["tap", "tap", "tap_and_check", "tap_and_check"]);
    assert!(declaration().project_dirs.is_empty());
}

fn layer(layer: ConfigLayer, text: &str) -> ConfigLayerSnapshot {
    ConfigLayerSnapshot::file(
        MODULE_ID,
        layer,
        "cingulate.jsonc",
        Some(text.as_bytes().to_vec()),
    )
}

#[test]
fn a_change_is_reviewed_with_its_old_and_new_value() {
    let user = |text| vec![layer(ConfigLayer::User, text)];
    let change = |layers, base| {
        let reply = review(ConfigReviewRequest::new(0, layers, base));
        assert!(reply.refusals.is_empty(), "{:?}", reply.refusals);
        reply.fields
    };
    // The first version with a setting, on a computer with approved settings.
    let empty = ConfigView::new(
        1,
        json!({}),
        Default::default(),
        vec![],
        ConfigStatus::Active,
    );
    let first = change(vec![], Some(empty));
    assert_eq!(first.len(), 1);
    assert_eq!(
        serde_json::to_value(&first[0].old).unwrap(),
        serde_json::to_value(RecordedValue::new(Value::Null)).unwrap()
    );
    let stricter = change(
        user("{ /* stricter */ \"card_check\": \"tap_and_check\", }"),
        Some(tap()),
    );
    assert_eq!(stricter.len(), 1);
    assert_eq!(stricter[0].path, PATH);
    assert_eq!(stricter[0].apply, ApplyKind::Live);
    assert_eq!(stricter[0].new_source, Layer::User);
    assert!(change(user(r#"{"card_check": "tap"}"#), Some(tap())).is_empty());
}

#[test]
fn a_change_that_does_not_fit_is_refused_in_words() {
    for (layers, code, reason) in [
        (
            layer(ConfigLayer::User, r#"{"card_check": "never"}"#),
            "value_invalid",
            INVALID,
        ),
        (
            layer(ConfigLayer::User, r#"{"card_check": true}"#),
            "value_invalid",
            INVALID,
        ),
        (
            layer(ConfigLayer::User, r#"{"unexpected": true}"#),
            "value_invalid",
            UNKNOWN,
        ),
        (layer(ConfigLayer::User, "{"), "value_invalid", NOT_JSON),
        (
            layer(ConfigLayer::Project, r#"{"card_check": "tap"}"#),
            "layer_forbidden",
            USER_ONLY,
        ),
        (
            layer(ConfigLayer::Workspace, "{}"),
            "layer_forbidden",
            USER_ONLY,
        ),
    ] {
        let reply = review(ConfigReviewRequest::new(0, vec![layers], None));
        assert!(reply.fields.is_empty());
        assert_eq!(reply.refusals.len(), 1, "{reason}");
        assert_eq!(reply.refusals[0].reasons, [reason]);
        assert_eq!(reply.refusals[0].code, code, "{reason}");
    }
}

#[tokio::test]
async fn an_unreadable_setting_never_counts_as_a_tap() {
    let handler = handler();
    let is = || handler.settings().card_check();
    assert_eq!(is(), CardCheck::TapAndCheck, "before the service answered");
    let mut wrong_status = serde_json::to_value(tap()).unwrap();
    wrong_status["status"] = json!("later");
    for unreadable in [
        view(json!({"card_check": true})),
        view(json!({"card_check": "off"})),
        view(json!({"card_check": null})),
        view(json!({"unexpected": 1})),
        view(json!([])),
        view(Value::Null),
        serde_json::from_value(wrong_status).unwrap(),
    ] {
        handler.config_apply(tap()).await.unwrap();
        assert_eq!(is(), CardCheck::Tap);
        handler.config_apply(unreadable.clone()).await.unwrap_err();
        assert_eq!(is(), CardCheck::TapAndCheck, "{unreadable:?}");
    }
    // Approved before the setting existed, so the default counts.
    handler.config_apply(view(json!({}))).await.unwrap();
    assert_eq!(is(), CardCheck::Tap);
    handler.on_config_error(ConfigError::Timeout).await;
    assert_eq!(is(), CardCheck::TapAndCheck);
}

#[tokio::test]
async fn only_the_persons_own_file_changes_the_setting() {
    let handler = handler();
    let is = || handler.settings().card_check();
    let strict = view(json!({"card_check": "tap_and_check"}));
    handler.config_apply(strict).await.unwrap();
    for source in [Layer::Project, Layer::Workspace, Layer::Fleet] {
        let mut foreign = tap();
        foreign.sources.insert(PATH.into(), source);
        handler.config_apply(foreign).await.unwrap_err();
        assert_eq!(is(), CardCheck::TapAndCheck, "{source:?}");
    }
    // News about a project says nothing about the person's own settings.
    for (own, foreign) in [("tap", "tap_and_check"), ("tap_and_check", "tap")] {
        let own = view(json!({"card_check": own}));
        handler.config_apply(own).await.unwrap();
        let before = is();
        let mut project = view(json!({"card_check": foreign}));
        project.project_id = Some("pj-0123456789abcdef".into());
        handler.config_apply(project).await.unwrap_err();
        handler
            .on_project_config_error("pj-0123456789abcdef".into(), ConfigError::Timeout)
            .await;
        assert_eq!(is(), before);
    }
}

#[tokio::test]
async fn a_refusal_of_the_service_leaves_the_settings_delivered_last() {
    let gated = |view| ConfigState::ConfigGated {
        view,
        refusal: ErrorBody::new("config_gated", "not approved"),
    };
    let handler = handler();
    handler
        .on_config_state(gated(ConfigAvailability::NoApprovedConfig))
        .await;
    assert_eq!(handler.settings().card_check(), CardCheck::TapAndCheck);
    let health = handler.health_report().detail.unwrap();
    assert!(health.contains("settings not read: config_gated"));
    handler.config_apply(tap()).await.unwrap();
    handler
        .on_config_state(gated(ConfigAvailability::LastView(tap())))
        .await;
    assert_eq!(handler.settings().card_check(), CardCheck::Tap);
}

#[tokio::test]
async fn health_and_one_log_line_say_that_the_settings_cannot_be_read() {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let lines = |text: &str| {
        let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        log.lines().filter(|line| line.contains(text)).count()
    };

    let dir = tempfile::tempdir().unwrap();
    let descriptor = cingulate_store::storage_descriptor(None, dir.path().to_str().unwrap());
    let handler = handler();
    handler.try_open(&descriptor).await.unwrap();
    assert_eq!(handler.health_report().status, HealthStatus::Ok);
    for outage in 1..=2 {
        for _ in 0..3 {
            handler.on_config_error(ConfigError::Timeout).await;
        }
        assert_eq!(lines("settings can't be read"), outage);
        let health = handler.health_report();
        assert_eq!(health.status, HealthStatus::Degraded);
        assert_eq!(health.summary.as_deref(), Some(UNREAD));
        assert_eq!(health.detail.as_deref(), Some("settings not read: timeout"));
        handler.config_apply(tap()).await.unwrap();
        assert_eq!(lines("settings can be read again"), outage);
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
    }
    // What the service shows of a summary, and where it expects a command.
    assert!(UNREAD.chars().count() <= subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS);
    assert!(UNREAD.ends_with("`ck module restart cingulate`"));
}

/// Accepts the question for the settings at the second try.
#[derive(Default)]
struct Daemon(Mutex<Vec<tokio::time::Instant>>);

#[async_trait::async_trait]
impl AccessRuntime for Daemon {
    async fn describe(&self, _: &cingulate_store::ScopeIdentity) -> Result<ScopeLife, String> {
        Err("not used".into())
    }
    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Transport("not used".into())
    }
    fn reread_settings(&self) -> bool {
        let mut asked = self.0.lock().unwrap();
        asked.push(tokio::time::Instant::now());
        asked.len() > 1
    }
}

#[tokio::test(start_paused = true)]
async fn a_question_without_an_answer_is_asked_again() {
    let handler = handler();
    let daemon = Arc::new(Daemon::default());
    handler.set_access_runtime(daemon.clone());
    let start = tokio::time::Instant::now();
    handler.on_config_error(ConfigError::Timeout).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    let asked = |daemon: &Daemon| -> Vec<u64> {
        let asked = daemon.0.lock().unwrap();
        asked.iter().map(|at| (*at - start).as_secs()).collect()
    };
    assert_eq!(asked(&daemon), [1, 3]);
    // Still no answer: the pauses grow. An answer ends the questions.
    handler.on_config_error(ConfigError::Timeout).await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(asked(&daemon), [1, 3, 64]);
    handler.on_config_error(ConfigError::Timeout).await;
    handler.config_apply(tap()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(asked(&daemon), [1, 3, 64]);
}

#[tokio::test]
async fn only_a_module_itself_learns_the_setting() {
    let handler = handler();
    let scope = |kind: &str, attributes: Value| {
        serde_json::from_value(json!({
            "owner": {"kind": "reserved", "module_id": "prefrontal"}, "ref": "session",
            "scope_epoch": 1, "kind": kind, "attributes": attributes, "owner_authorized": true
        }))
        .unwrap()
    };
    let module = |id: &str| Stamp {
        principal: Some(format!("reserved:{id}")),
        ..Stamp::default()
    };
    let ask = |stamp: Stamp| {
        let handler = handler.clone();
        async move { handler.dispatch(&stamp, QUERY, json!({})).await }
    };
    assert_eq!(
        ask(module("claustrum")).await.unwrap(),
        json!({"card_check": "tap_and_check"})
    );
    handler.config_apply(tap()).await.unwrap();
    assert_eq!(
        ask(module("claustrum")).await.unwrap(),
        json!({"card_check": "tap"})
    );

    let fingerprint = "11111111111111111111111111111111";
    for (who, stamp) in [
        ("nobody", Stamp::default()),
        (
            "a local program",
            Stamp {
                principal: Some("direct".into()),
                ..Stamp::default()
            },
        ),
        (
            "an agent",
            Stamp {
                scope: Some(scope("head", json!({"agent_id": "agent-alf"}))),
                carried_agent_id: "agent-alf".into(),
                ..module("prefrontal")
            },
        ),
        (
            "an agent's worker",
            Stamp {
                scope: Some(scope("worker", Value::Object(Map::new()))),
                ..module("aft")
            },
        ),
        (
            "the desktop app",
            Stamp {
                principal: Some("direct".into()),
                operator_app: Some("alfonso-desktop".into()),
                operator_surface: true,
                ..Stamp::default()
            },
        ),
        (
            "a paired phone",
            Stamp {
                harness: format!("fed-phone:{fingerprint}"),
                operator_surface: true,
                ..module("callosum")
            },
        ),
        (
            "a paired computer",
            Stamp {
                harness: format!("fed-computer:{fingerprint}"),
                ..module("callosum")
            },
        ),
    ] {
        let refusal = ask(stamp).await.unwrap_err();
        assert_eq!(refusal.code, "elicitation_requester_refused", "{who}");
    }
    assert!(OPERATIONS.iter().any(|(name, _)| *name == QUERY));
    assert!(PAIRED_OPERATIONS.iter().all(|served| served.name != QUERY));
}
