#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeMap, fs, time::Duration};

use ck_cingulate::Stamp;
use serde_json::json;
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, Principal, RouteTarget};

#[tokio::test]
async fn desktop_trust_required_vectors_match_real_handler() {
    let root = support::corpus("desktop-trust-required-v1");
    let fixture = support::Fixture::open(None).await;
    let direct = Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("desktop", "vector-session"),
        )
        .with_principal(Principal::Direct),
    );
    let id = fixture.request(&direct, support::app_body()).await;
    let before = fixture.rows();
    let mut files = BTreeMap::new();
    for (name, method, params) in [
        ("list-pending", "consent.list_pending", json!({})),
        ("watch-pending", "consent.watch_pending", json!({})),
        (
            "answer",
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        ),
    ] {
        let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
        let outcome = if method == "consent.watch_pending" {
            let (items, outcome) = watch_pending::Watch::open(&fixture.handler, &direct, params)
                .drain()
                .await;
            assert!(items.is_empty(), "refusal must precede the first item");
            outcome
        } else {
            tokio::time::timeout(
                Duration::from_secs(5),
                fixture.handler.handle_stamped(&direct, &request),
            )
            .await
            .expect("operator request returned within 5 s")
        };
        assert!(
            matches!(&outcome, HandlerOutcome::Error { code, .. } if code == "elicitation_operator_required"),
            "{method}: {outcome:?}"
        );
        files.insert(format!("{name}-request.json"), request);
        files.insert(
            format!("{name}-refusal.json"),
            watch_pending::refusal(outcome),
        );
    }
    assert_eq!(fixture.rows(), before, "a refusal must not settle the card");

    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_DESKTOP_TRUST_REQUIRED_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let mut actual: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    actual.sort_unstable();
    assert!(actual.iter().eq(files.keys()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn desktop_trust_required_checksum_manifest_pin() {
    let root = support::corpus("desktop-trust-required-v1");
    assert_eq!(
        format!(
            "{:x}",
            Sha256::digest(fs::read(root.join("SHA256SUMS")).unwrap())
        ),
        "273dc3625825c54978e7cf08c9f9b116612a4a0b842e647d736e1a42bf929686"
    );
}
