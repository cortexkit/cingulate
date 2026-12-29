//! Where a card is announced: in the app on this computer first if it can be allowed
//! there, else only on the phone.
use cingulate_decode::ConsentRequest;
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    flow_install_grants::{fixture_on, FLEET_LOCAL},
    sandbox, support,
};

fn alfonso() -> Stamp {
    let target = RouteTarget::ManagementSurface {
        module_id: "cingulate".into(),
    };
    let app = OperatorApp::new("alfonso-desktop", 5);
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            target,
            BindIdentity::new("desktop", "unused-session"),
        )
        .with_principal(Principal::Direct)
        .with_peer(RouteBindPeer::new().with_operator_app(Some(app))),
    )
}

struct Case {
    name: &'static str,
    now: i64,
    filer: Stamp,
    filing: Value,
    needed: &'static [&'static str],
}

fn cases() -> Vec<Case> {
    let sample = |set: &str, file: &str, pointer: &str| {
        support::sample(set, file).pointer(pointer).unwrap().clone()
    };
    vec![
        Case {
            name: "a command",
            now: 1_700_000_000_000,
            filer: sandbox::filer("aft"),
            filing: sandbox::filing("place"),
            needed: &["sandbox-escape-approval"],
        },
        Case {
            name: "a setting",
            now: 1_700_000_000_000,
            filer: support::stamp("reserved:callosum"),
            filing: sample("config-plan-filed-v1", "own-file.json", "/filing/params"),
            needed: &["config-plan"],
        },
        Case {
            name: "a project's settings file",
            now: 1_700_000_000_000,
            filer: support::stamp("reserved:callosum"),
            filing: sample(
                "config-plan-filed-v1",
                "project-file.json",
                "/filing/params",
            ),
            needed: &["config-plan", "config-plan-files"],
        },
        Case {
            name: "a saved key for an hour",
            now: 1_700_000_000_000,
            filer: support::stamp("reserved:claustrum"),
            filing: sample(
                "secret-hour-v1",
                "worker-card.json",
                "/local-desktop/file/params",
            ),
            needed: &["secret-use-approval", "secret-use-envelope", "secret-hour"],
        },
        Case {
            name: "signing in with a saved login",
            now: 1_700_000_000_000,
            filer: support::stamp("reserved:claustrum"),
            filing: sample(
                "secret-sign-in-v1",
                "worker-card.json",
                "/local-desktop/file/params",
            ),
            needed: &[
                "secret-use-approval",
                "secret-use-envelope",
                "secret-sign-in",
            ],
        },
        Case {
            name: "an automation with a key and a connection",
            now: 1_800_000_000_000,
            filer: support::stamp("reserved:basal"),
            filing: sample(
                "flow-install-grants-v2",
                "one-key-and-connection.json",
                "/filing/params",
            ),
            needed: &[
                "secret-use-approval",
                "flow-install-entry-statements",
                "flow-install-fleet-statements",
                "flow-install-grants",
            ],
        },
        Case {
            name: "a recovery passkey",
            now: 1_800_000_000_000,
            filer: support::stamp("reserved:claustrum"),
            filing: sample(
                "vault-recovery-passkey-served-v1.1",
                "recovery-passkey-filing-request.json",
                "/params",
            ),
            needed: &["vault-recovery-passkey"],
        },
    ]
}

/// The place of the notice when Alfonso here named `features`, and whether it could
/// go on to allow the card.
async fn filed(case: &Case, features: &[&str]) -> (Value, bool) {
    // Permissions for an automation name this computer, which Connected Devices knows.
    let f = match case.filing["kind"].as_str() {
        Some("flow_install") => fixture_on(true, FLEET_LOCAL).await,
        _ => support::Fixture::open(None).await,
    };
    f.clock.set(case.now);
    let list = json!({"clientFeatures":features});
    f.ok(&alfonso(), "consent.list_pending", list).await;
    f.app_is_known().await;
    let id = f.request(&case.filer, case.filing.clone()).await;
    let body: String = f
        .sql()
        .query_row("SELECT body_json FROM access_notices", [], |row| row.get(0))
        .unwrap();
    let notice: Value = serde_json::from_str(&body).unwrap();
    let card = f.stored_record(&id);
    let yes = card
        .request
        .options
        .iter()
        .find(|one| one.effect != "decline");
    let answer = json!({
        "elicitationId":id, "choiceId":yes.unwrap().id, "clientFeatures":features,
    });
    // This answer has no signature. Only a refusal for a missing feature counts here.
    let refusal = f.call(&alfonso(), "consent.answer", answer).await.err();
    let refusal = refusal
        .map(|refusal| refusal.to_string())
        .unwrap_or_default();
    let allowed = !refusal.contains("clientFeatures");
    (notice["fields"]["phone_only"].clone(), allowed)
}

#[tokio::test]
async fn alfonso_on_this_computer_hears_first_of_what_it_can_allow() {
    for case in cases() {
        let name = case.name;
        let request = ConsentRequest::decode(case.filing.clone()).unwrap();
        assert_eq!(
            request.features_to_allow().unwrap().unwrap(),
            case.needed,
            "{name}"
        );
        assert_eq!(
            filed(&case, case.needed).await,
            (json!(false), true),
            "{name}"
        );
        for missing in case.needed {
            let rest: Vec<_> = case
                .needed
                .iter()
                .copied()
                .filter(|one| one != missing)
                .collect();
            let without = filed(&case, &rest).await;
            assert_eq!(without, (json!(true), false), "{name} without {missing}");
        }
    }
}
